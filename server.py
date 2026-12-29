# Copyright (c) 2026 NexShare. Developed and owned by Divyanshu Pandey. All rights reserved.
# https://i-am-divyanshu.netlify.app/
"""
NexShare - host-controlled LAN file sharing server.

Only items explicitly approved by the host are reachable by clients.
Clients never send or receive filesystem paths; they use opaque IDs.
"""

import argparse
import atexit
import base64
import signal
import stat
import subprocess
import html
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import socket
import sys
import threading
import time
import uuid
import webbrowser
from http import HTTPStatus
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, unquote, quote

APP_NAME = "NexShare"
DEFAULT_PORT = 8789
INDEX_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server.html")
if not os.path.isfile(INDEX_FILE):  # browsers rename repeat downloads
    INDEX_FILE = os.path.join(os.path.dirname(INDEX_FILE), "server.html")
CHUNK = 256 * 1024
MAX_JSON_BODY = 64 * 1024
SLOTS = threading.BoundedSemaphore(64)
PICKER = threading.Lock()
STATS = {}

LOCK = threading.RLock()
# id -> {"id","kind":"file"|"folder","root":realpath,"name","enabled","added"}
SHARES = {}
# Opaque per-file IDs for files inside approved folders are computed on demand
# from (share_id, relative path) and verified against the share root on every request.

TOKEN = secrets.token_urlsafe(24)
STARTED = time.time()
ALLOW_REMOTE_HOST_MGMT = False  # set with --allow-remote-host
TUNNEL = None  # TunnelManager, created in main()


# ---------- path helpers ----------

def resolve_real(path):
    """Return the real absolute path, following symlinks, or None."""
    try:
        return os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    except (OSError, ValueError):
        return None


def is_within(child, parent):
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False


def safe_relpath_parts(rel):
    """Accept only plain relative components: no '', '.', '..', separators, NULs."""
    if rel in ("", None):
        return []
    parts = []
    for p in rel.replace(os.sep, "/").split("/"):
        if p in ("", "."):
            continue
        if p == ".." or "\x00" in p or "/" in p:
            raise ValueError("invalid path component")
        parts.append(p)
    return parts


def resolve_in_share(share, rel):
    """Resolve a relative path inside an approved share, rejecting escapes."""
    parts = safe_relpath_parts(rel)
    if os.path.realpath(share["root"]) != share["root"]:
        return None  # share root was replaced by a link
    if share["kind"] == "file":
        if parts:
            return None
        target = share["root"]
    else:
        target = os.path.join(share["root"], *parts) if parts else share["root"]
        target = os.path.realpath(target)  # follows symlinks
        if not is_within(target, share["root"]):
            return None
    return target if os.path.exists(target) else None


def file_info(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    return {"size": st.st_size, "ext": ext, "mtime": int(st.st_mtime),
            "is_dir": os.path.isdir(path)}


def walk_folder(share, rel=""):
    """One folder level. Returns None if it is not an approved, readable folder."""
    base = resolve_in_share(share, rel)
    if not base or not os.path.isdir(base):
        return None
    items = []
    try:
        with os.scandir(base) as entries:
            for e in entries:
                try:
                    child = "/".join(safe_relpath_parts(rel) + [e.name])
                    if not resolve_in_share(share, child):
                        continue  # escaping or broken symlink
                    st = e.stat()
                    folder = stat.S_ISDIR(st.st_mode)
                    if not folder and not stat.S_ISREG(st.st_mode):
                        continue
                    items.append({"id": share["id"] + "." + encode_rel(child), "name": e.name,
                                  "is_dir": folder, "size": 0 if folder else st.st_size,
                                  "ext": "" if folder else os.path.splitext(e.name)[1].lower().lstrip("."),
                                  "mtime": int(st.st_mtime)})
                except (OSError, ValueError):
                    continue
    except OSError:
        return None
    items.sort(key=lambda i: (not i["is_dir"], i["name"].lower()))
    return items


def folder_stats(root):
    """Recursive (size, file count), cached 5s. Linked folders are not descended."""
    hit = STATS.get(root)
    if hit and time.time() - hit[0] < 5:
        return hit[1]
    size = count = 0
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if os.path.normcase(os.path.realpath(os.path.join(base, d)))
                   == os.path.normcase(os.path.join(base, d))]
        for n in files:
            try:
                real = os.path.realpath(os.path.join(base, n))
                st = os.stat(real)
                if is_within(real, root) and stat.S_ISREG(st.st_mode):
                    size, count = size + st.st_size, count + 1
            except OSError:
                pass
    STATS[root] = (time.time(), (size, count))
    return size, count


def open_safe(share, target):
    """Open a validated file, refusing symlinks swapped in after validation."""
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, name, 0)
    if os.open in os.supports_dir_fd:
        base = share["root"] if share["kind"] == "folder" else os.path.dirname(share["root"])
        fd = os.open(base, os.O_RDONLY)
        for part in os.path.relpath(target, base).split(os.sep):
            try:
                nxt = os.open(part, flags, dir_fd=fd)
            finally:
                os.close(fd)
            fd = nxt
    else:
        fd = os.open(target, flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("not a regular file")
    return os.fdopen(fd, "rb")


# ---------- auth ----------

def is_localhost(addr):
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def host_authorized(handler):
    """Host controls need the startup token AND a direct local connection.
    Requests that came through the tunnel or any proxy are refused, even with the token."""
    provided = handler.headers.get("X-Host-Token", "")
    if not secrets.compare_digest(provided.encode(), TOKEN.encode()):
        return False
    if request_via_tunnel(handler):
        return False
    return ALLOW_REMOTE_HOST_MGMT or is_localhost(handler.client_address[0])


PICK_SCRIPT = """
import json, sys, tkinter as tk
from tkinter import filedialog as fd
r = tk.Tk(); r.withdraw(); r.attributes('-topmost', True)
out = []
if sys.argv[1] == 'folder':
    while True:
        p = fd.askdirectory(title='Choose a folder (Cancel when finished)')
        if not p: break
        out.append(p)
else:
    out = list(fd.askopenfilenames(title='NexShare - choose files'))
print(json.dumps(out))
"""


def pick_path_gui(kind):
    """Run Tk in its own process: Tk is not safe on server threads."""
    if not PICKER.acquire(blocking=False):
        return "busy"
    try:
        r = subprocess.run([sys.executable, "-c", PICK_SCRIPT, kind],
                           capture_output=True, text=True, timeout=600)
        return json.loads(r.stdout) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        PICKER.release()


# ---------- share operations ----------

def add_share(path, kind_hint=None):
    real = resolve_real(path)
    if not real:
        return None, "invalid path"
    if not os.path.exists(real):
        return None, "path does not exist"
    if os.path.isdir(real):
        kind = "folder"
    elif os.path.isfile(real):
        kind = "file"
    else:
        return None, "not a regular file or folder"
    if kind_hint and kind_hint != kind:
        return None, f"expected {kind_hint}, got {kind}"
    if not os.access(real, os.R_OK):
        return None, "permission denied"
    with LOCK:
        for s in SHARES.values():
            if s["root"] == real:
                return None, "already shared"
        sid = uuid.uuid4().hex[:16]
        SHARES[sid] = {"id": sid, "kind": kind, "root": real,
                       "name": os.path.basename(real) or real,
                       "enabled": True, "added": int(time.time())}
    return sid, None


def public_share(s):
    info = file_info(s["root"]) or {"size": 0, "ext": "", "mtime": 0, "is_dir": s["kind"] == "folder"}
    out = {"id": s["id"], "kind": s["kind"], "name": s["name"], "enabled": s["enabled"],
           "added": s["added"], "size": info["size"], "ext": info["ext"],
           "mtime": info["mtime"], "available": os.path.exists(s["root"])}
    if s["kind"] == "folder":
        out["size"], out["count"] = folder_stats(s["root"])
    return out


def mime_for(name):
    return mimetypes.guess_type(name)[0] or "application/octet-stream"


def content_disposition(name):
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name, errors='replace')}"


# ---------- host / origin trust ----------

PROXY_HEADERS = ("CF-Ray", "CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded")
_LOCAL_IP_CACHE = (0.0, frozenset())


def hostname_of(host_header):
    """Lowercase hostname from a Host header value, without port. None if malformed."""
    try:
        name = (urlparse("//" + host_header).hostname or "").rstrip(".").lower()
    except ValueError:
        return None
    return name or None


def local_ip_set():
    """This machine's IPv4 addresses, cached for 30 seconds."""
    global _LOCAL_IP_CACHE
    ts, ips = _LOCAL_IP_CACHE
    if time.time() - ts > 30:
        ips = frozenset(local_ips())
        _LOCAL_IP_CACHE = (time.time(), ips)
    return ips


def request_via_tunnel(handler):
    """True when the request came through a reverse proxy or the Cloudflare tunnel.

    The tunnel connector talks to us from 127.0.0.1, so the client address alone
    cannot tell a public visitor from the host. Any proxy header, or the live tunnel
    hostname, marks the request as remote. Spoofing these headers only makes a
    request more restricted, never less.
    """
    if any(handler.headers.get(h) for h in PROXY_HEADERS):
        return True
    host = hostname_of(handler.headers.get("Host") or "")
    live = TUNNEL.active_host() if TUNNEL else None
    return bool(live) and host == live


def host_is_trusted(handler):
    """Allow only: localhost, this PC's own hostname and addresses, and the one live
    tunnel hostname. Browser Origin, when sent, must match that same host and port
    (https only for the tunnel). Any other Host is refused, which blocks DNS rebinding."""
    host_hdr = handler.headers.get("Host")
    origin = handler.headers.get("Origin")
    if not host_hdr:
        return origin is None
    try:
        parsed = urlparse("//" + host_hdr)
        name = (parsed.hostname or "").rstrip(".").lower()
        host_port = parsed.port
    except ValueError:
        return False
    if not name:
        return False

    live = TUNNEL.active_host() if TUNNEL else None
    via_tunnel = bool(live) and name == live
    if not via_tunnel:
        me = socket.gethostname().lower().rstrip(".")
        allowed_names = {"localhost", me, me + ".local"}
        try:
            ip = ipaddress.ip_address(name)
            ok_host = ip.is_loopback or name in local_ip_set()
        except ValueError:
            ok_host = name in allowed_names
        if not ok_host:
            return False

    if origin is not None:
        try:
            po = urlparse(origin)
            origin_host = (po.hostname or "").rstrip(".").lower()
            origin_port = po.port
        except ValueError:
            return False
        if po.scheme not in ("http", "https") or origin_host != name:
            return False
        if via_tunnel and po.scheme != "https":
            return False
        default = 443 if po.scheme == "https" else 80
        if (origin_port or default) != (host_port or default):
            return False
    return True


# ---------- Cloudflare Quick Tunnel ----------

CLOUDFLARED_PATHS = (r"C:\cloudflared\cloudflared.exe",)
TUNNEL_URL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tunnel_url.txt")
TRYCLOUDFLARE_RE = re.compile(r"https://([a-z0-9-]+\.trycloudflare\.com)\b", re.IGNORECASE)
REGISTERED_RE = re.compile(r"Registered tunnel connection")
ERROR_RE = re.compile(r"\b(ERR|ERROR|FTL|FATAL)\b")
RETRY_BASE = 3        # first reconnect waits this many seconds
RETRY_MAX = 60        # backoff never exceeds this
URL_TIMEOUT = 60      # seconds to wait for cloudflared to print a public URL
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200  # keeps Ctrl+C from reaching cloudflared directly

_console_lock = threading.Lock()


def say(msg):
    """Print from any thread without interleaving lines."""
    with _console_lock:
        print(msg, flush=True)


def find_cloudflared():
    """cloudflared at the configured Windows path first, then anything on PATH."""
    for candidate in CLOUDFLARED_PATHS:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which("cloudflared")


def remove_url_file():
    try:
        os.remove(TUNNEL_URL_FILE)
    except OSError:
        pass


def _die_with_parent():
    """Linux: ask the kernel to SIGTERM cloudflared if NexShare dies, even by kill -9.
    Runs in the child just before exec. Silently skipped if unavailable."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG = 1
    except Exception:
        pass


class KillOnCloseJob:
    """Windows only. A Job Object with KILL_ON_JOB_CLOSE: when this Python process
    exits for any reason, even a crash or closed console window, Windows kills
    cloudflared. Uses ctypes from the standard library. Off on other platforms,
    where stop() terminates the child explicitly."""

    def __init__(self):
        self.k32 = None
        self.handle = None
        if os.name != "nt":
            return
        try:
            import ctypes
            from ctypes import wintypes

            class BASIC(ctypes.Structure):
                _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                            ("PerJobUserTimeLimit", ctypes.c_int64),
                            ("LimitFlags", wintypes.DWORD),
                            ("MinimumWorkingSetSize", ctypes.c_size_t),
                            ("MaximumWorkingSetSize", ctypes.c_size_t),
                            ("ActiveProcessLimit", wintypes.DWORD),
                            ("Affinity", ctypes.c_size_t),
                            ("PriorityClass", wintypes.DWORD),
                            ("SchedulingClass", wintypes.DWORD)]

            class IO(ctypes.Structure):
                _fields_ = [(n, ctypes.c_uint64) for n in (
                    "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

            class EXT(ctypes.Structure):
                _fields_ = [("BasicLimitInformation", BASIC), ("IoInfo", IO),
                            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.SetInformationJobObject.restype = wintypes.BOOL
            k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
            k32.AssignProcessToJobObject.restype = wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]

            job = k32.CreateJobObjectW(None, None)
            if not job:
                return
            info = EXT()
            info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
                k32.CloseHandle(job)
                return
            self.k32, self.handle = k32, job
        except Exception:
            self.k32, self.handle = None, None

    def assign(self, proc):
        if not self.handle:
            return False
        try:
            return bool(self.k32.AssignProcessToJobObject(self.handle, int(proc._handle)))
        except Exception:
            return False

    def close(self):
        if self.handle:
            try:
                self.k32.CloseHandle(self.handle)  # closing kills any process still in the job
            except Exception:
                pass
            self.handle = None


class TunnelManager:
    """Runs `cloudflared tunnel --url` in the background and keeps it running.

    The hostname printed by cloudflared is the only tunnel hostname the request
    validator trusts. It is set when a URL is issued and cleared the moment the
    process exits, so an old URL is never accepted or shown as active.
    """

    def __init__(self, local_url, enabled=True):
        self.local_url = local_url
        self.enabled = enabled
        self.binary = None
        self.status = "disabled" if not enabled else "connecting"
        self.retry_in = None
        self.host = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._stopped = False
        self._thread = None
        self._proc = None
        self._got_url = False
        self._last_error = ""
        self._job = KillOnCloseJob()

    # ---- state ----
    def _set(self, status, detail, retry_in=None):
        with self._lock:
            self.status, self.retry_in = status, retry_in
        if status == "connected":
            say(f"[OK] Public server connected: {detail}")
        else:
            say(f"[tunnel] {status.upper()}: {detail}")

    def active_host(self):
        with self._lock:
            return self.host

    def public_status(self):
        """What the frontend may see. Never includes paths, tokens or error text."""
        with self._lock:
            live = self.status == "connected" and self.host
            return {"status": self.status,
                    "url": f"https://{self.host}" if live else None,
                    "retry_in": self.retry_in}

    # ---- lifecycle ----
    def start(self):
        if not self.enabled:
            return self._set("disabled", "started with --no-tunnel")
        if self._thread and self._thread.is_alive():
            return  # one supervisor and one cloudflared process at a time
        remove_url_file()  # never leave a previous session's URL on disk
        self.binary = find_cloudflared()
        if not self.binary:
            self.status = "unavailable"
            return self._set("unavailable",
                             "cloudflared.exe not found (checked C:\\cloudflared\\cloudflared.exe and PATH). "
                             "Local access still works.")
        self._thread = threading.Thread(target=self._supervise, name="cloudflared", daemon=True)
        self._thread.start()

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        self._stop.set()
        proc = self._proc
        if proc is not None:
            self._kill(proc)
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=10)
        self._clear_url()
        self._job.close()
        if self._thread:
            self._set("offline", "tunnel stopped")

    def _supervise(self):
        failures = 0
        while not self._stop.is_set():
            self._set("connecting", "starting cloudflared")
            got_url = self._run_once()
            if self._stop.is_set():
                break
            if got_url:
                failures = 0  # it was working, so restart quickly
            delay = min(RETRY_MAX, RETRY_BASE * 2 ** failures)
            failures += 1
            reason = self._last_error or "tunnel stopped"
            self._set("reconnecting", f"{reason}. Retrying in {delay}s", retry_in=delay)
            if self._stop.wait(delay):
                break

    def _run_once(self):
        """Run one cloudflared process until it exits. Returns True if it issued a URL."""
        self._got_url = False
        self._last_error = ""
        cmd = [self.binary, "tunnel", "--no-autoupdate", "--url", self.local_url]
        flags = (CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP) if os.name == "nt" else 0
        try:
            preexec = _die_with_parent if sys.platform.startswith("linux") else None
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                    errors="replace", bufsize=1, creationflags=flags,
                                    preexec_fn=preexec)
        except OSError as e:
            self._last_error = f"could not start cloudflared ({e.strerror or e})"
            return False
        self._proc = proc
        self._job.assign(proc)
        reader = threading.Thread(target=self._read_output, args=(proc,), daemon=True)
        reader.start()
        started = time.time()
        try:
            while not self._stop.is_set():
                try:
                    code = proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    if not self._got_url and time.time() - started > URL_TIMEOUT:
                        self._last_error = f"cloudflared gave no public URL within {URL_TIMEOUT}s"
                        break
                    continue
                self._last_error = self._last_error or f"cloudflared exited (code {code})"
                break
        finally:
            self._kill(proc)
            self._proc = None
            self._clear_url()
            reader.join(timeout=3)
        return self._got_url

    def _read_output(self, proc):
        """Reads cloudflared's output so the process never blocks on a full pipe."""
        try:
            for raw in proc.stdout:
                line = raw.strip()
                if not line:
                    continue
                m = TRYCLOUDFLARE_RE.search(line)
                if m:
                    self._activate(m.group(1).lower())
                elif REGISTERED_RE.search(line):
                    with self._lock:
                        host, status = self.host, self.status
                    if host and status != "connected":
                        self._set("connected", f"https://{host}")
                elif ERROR_RE.search(line):
                    self._last_error = line[-300:]
                    say(f"[cloudflared] {line[-300:]}")
        except (OSError, ValueError):
            pass  # pipe closed while stopping

    def _activate(self, host):
        with self._lock:
            if self.host == host:
                return
            self.host = host
            self._got_url = True
        try:
            tmp = TUNNEL_URL_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(f"https://{host}\n")
            os.replace(tmp, TUNNEL_URL_FILE)
        except OSError as e:
            say(f"[tunnel] could not write tunnel_url.txt: {e.strerror or e}")
        self._set("connecting", f"public URL issued: https://{host} (waiting for Cloudflare to register it)")

    def _clear_url(self):
        with self._lock:
            self.host = None
        remove_url_file()

    def _kill(self, proc):
        if proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                # /T also stops anything cloudflared started, which a plain kill would leave behind
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                               capture_output=True, timeout=15)
            else:
                proc.terminate()
            proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.SubprocessError:
                pass


# ---------- HTTP handler ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "NexShare/1.2"
    sys_version = ""
    timeout = 60

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        """Suppressed: routine request lines are noise. Errors are reported by log_request."""

    def log_request(self, code="-", size="-"):
        """Print only server-side failures (5xx), so real problems stay visible."""
        if str(code).startswith("5"):
            sys.stderr.write("[%s] server error %s on %s\n" % (time.strftime("%H:%M:%S"), code, self.path))

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        length = int(self.headers.get("Content-Length", ""))
        if not 0 <= length <= MAX_JSON_BODY:
            raise ValueError("bad body size")
        body = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(body, dict):
            raise ValueError("JSON object required")
        return body

    def serve_index(self):
        try:
            with open(INDEX_FILE, "rb") as f:
                body = f.read()
        except OSError:
            return self.send_json(HTTPStatus.NOT_FOUND, {"error": "index.html not found beside server"})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                         "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                         "font-src 'self' https://fonts.gstatic.com data:; script-src 'self' 'unsafe-inline'; "
                         "frame-ancestors 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def valid_host(self):
        """Host and Origin must name this PC, its loopback, or the live tunnel hostname."""
        return host_is_trusted(self)

    def guard(self, route):
        try:
            if not self.valid_host():
                return self.send_json(403, {"error": "untrusted Host or Origin. Open NexShare at http://localhost:%d or via the current public link" % self.server.server_address[1]})
            route()
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception as e:
            self.log_message("internal error: %r", e)
            try:
                self.send_json(500, {"error": "internal server error"})
            except OSError:
                pass

    # ---- GET ----
    def do_GET(self):
        self.guard(self.route_get)

    def route_get(self):
        url = urlparse(self.path)
        p = url.path
        if p in ("/", "/index.html"):
            return self.serve_index()
        if p.startswith("/api/browse/"):
            return self.api_browse(p[len("/api/browse/"):])
        if p == "/api/state":
            return self.api_state()
        if p == "/api/tunnel":
            return self.api_tunnel()
        if p.startswith("/api/file/"):
            return self.api_file(p[len("/api/file/"):], url.query)
        if p.startswith("/api/"):
            return self.send_json(404, {"error": "not found"})
        self.send_json(404, {"error": "not found"})

    def api_state(self):
        with LOCK:
            snapshot = [dict(s) for s in SHARES.values()]
        shares = [public_share(s) for s in snapshot]
        remote = request_via_tunnel(self)
        # Clients receive no paths. Public (tunnel) visitors also get no LAN addresses.
        ips = [] if remote else local_ips()
        self.send_json(200, {
            "app": APP_NAME, "port": self.server.server_address[1],
            "server_ips": ips, "uptime": int(time.time() - STARTED),
            "sharing_enabled": any(s["enabled"] for s in shares),
            "shares": [s for s in shares if s["enabled"]],
            "host_mode": not remote and is_localhost(self.client_address[0]),
        })

    def api_tunnel(self):
        """Public link status. Carries only the status, the URL when live, and a retry delay."""
        if TUNNEL is None:
            return self.send_json(200, {"status": "disabled", "url": None, "retry_in": None})
        self.send_json(200, TUNNEL.public_status())

    def lookup(self, item_id):
        sid, _, token = item_id.partition(".")
        rel = decode_rel(token)
        with LOCK:
            share = SHARES.get(sid)
        if rel is None:
            self.send_json(400, {"error": "invalid item"})
        elif not share or not share["enabled"]:
            self.send_json(404, {"error": "not available"})
        else:
            try:
                target = resolve_in_share(share, rel)
                if target:
                    return share, rel, target
                self.send_json(404, {"error": "not available"})
            except (ValueError, OSError):
                self.send_json(400, {"error": "invalid path"})
        return None

    def api_browse(self, item_id):
        found = self.lookup(item_id)
        if not found:
            return
        share, rel, _ = found
        items = walk_folder(share, rel)
        if items is None:
            return self.send_json(403, {"error": "folder cannot be read"})
        crumbs, parts = [{"id": share["id"], "name": share["name"]}], safe_relpath_parts(rel)
        for n, name in enumerate(parts, 1):
            crumbs.append({"id": share["id"] + "." + encode_rel("/".join(parts[:n])), "name": name})
        self.send_json(200, {"items": items, "crumbs": crumbs})

    def api_file(self, item_id, query):
        found = self.lookup(item_id)
        if not found:
            return
        share, _, target = found
        if os.path.isdir(target):
            return self.send_json(400, {"error": "is a folder"})
        try:
            f = open_safe(share, target)
        except PermissionError:
            return self.send_json(403, {"error": "permission denied"})
        except OSError:
            return self.send_json(404, {"error": "file unavailable"})
        with f:
            size = os.fstat(f.fileno()).st_size
            name = os.path.basename(target)
            mime = mime_for(name)
            inline = query == "inline=1" and (mime == "application/pdf" or
                                              mime.split("/")[0] in ("image", "video", "audio"))
            start, end, status = 0, size - 1, 200
            m = re.fullmatch(r"bytes=(\d{0,18})-(\d{0,18})", self.headers.get("Range", ""))
            if m and any(m.groups()):
                a, b = m.groups()
                if not a:
                    start, ok = max(0, size - int(b)), int(b) > 0 and size > 0
                else:
                    start, ok = int(a), int(a) < size
                    if b:
                        if int(b) < start:
                            start, ok = 0, None  # invalid syntax: ignore
                        else:
                            end = min(int(b), size - 1)
                if ok is False:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status = 206 if ok else 200
            try:
                self.send_response(status)
                self.send_header("Content-Type", mime)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(end - start + 1))
                if status == 206:
                    self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
                disp = content_disposition(name).split("; ", 1)[1]
                self.send_header("Content-Disposition", f"{'inline' if inline else 'attachment'}; {disp}")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                if mime != "application/pdf":  # sandbox breaks built-in PDF viewers
                    self.send_header("Content-Security-Policy",
                                     "sandbox; default-src 'none'; img-src 'self'; media-src 'self'")
                self.end_headers()
                if self.command == "HEAD":
                    return
                f.seek(start)
                remaining = end - start + 1
                while remaining > 0:
                    chunk = f.read(min(CHUNK, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
            except (ConnectionError, TimeoutError):
                pass

    # ---- POST (host only) ----
    def do_POST(self):
        self.guard(self.route_post)

    def route_post(self):
        p = urlparse(self.path).path
        if not p.startswith("/api/host/"):
            return self.send_json(404, {"error": "not found"})
        if not host_authorized(self):
            ok = secrets.compare_digest(self.headers.get("X-Host-Token", "").encode(), TOKEN.encode())
            if ok and request_via_tunnel(self):
                msg = "host controls are not available through the public link; use http://localhost on the server PC"
            else:
                msg = ("host controls only work from http://localhost on the server PC"
                       if ok else "wrong or missing host token")
            return self.send_json(403, {"error": msg})
        try:
            body = self.read_json()
        except (ValueError, OSError, RecursionError):
            return self.send_json(400, {"error": "invalid JSON request"})

        if p == "/api/host/pick":
            kind = body.get("kind", "file")
            if kind not in ("file", "folder"):
                return self.send_json(400, {"error": "invalid kind"})
            paths = pick_path_gui(kind)
            if paths == "busy":
                return self.send_json(409, {"error": "a file picker is already open on the server desktop"})
            if paths is None:
                return self.send_json(200, {"available": False,
                                            "message": "Tkinter not available; use manual path entry"})
            added, errors = [], []
            for path in paths:
                sid, err = add_share(path, kind_hint=("folder" if kind == "folder" else "file"))
                (added.append(sid) if sid else errors.append({"path": path, "error": err}))
            return self.send_json(200, {"available": True, "added": added, "errors": errors})

        if p == "/api/host/add":
            paths = body.get("paths", [])
            if not isinstance(paths, list) or not paths or len(paths) > 500:
                return self.send_json(400, {"error": "provide 1-500 paths"})
            added, errors = [], []
            for path in paths:
                if not isinstance(path, str) or not path.strip():
                    errors.append({"path": str(path), "error": "empty path"})
                    continue
                line = path.strip().strip('"')
                # commas separate paths unless the whole line is a real file name
                many = [line] if os.path.exists(os.path.expanduser(line)) else line.split(",")
                for one in filter(None, (x.strip().strip('"') for x in many)):
                    sid, err = add_share(one)
                    (added.append(sid) if sid else errors.append({"path": one, "error": err}))
            return self.send_json(200, {"added": added, "errors": errors})

        if p == "/api/host/remove":
            ids = body.get("ids", [])
            with LOCK:
                for i in ids if isinstance(ids, list) else []:
                    SHARES.pop(str(i), None)
            return self.send_json(200, {"ok": True})

        if p == "/api/host/toggle":
            sid = str(body.get("id", ""))
            with LOCK:
                s = SHARES.get(sid)
                if not s:
                    return self.send_json(404, {"error": "unknown item"})
                if "enabled" in body:
                    s["enabled"] = bool(body["enabled"])
                else:
                    s["enabled"] = not s["enabled"]
                state = s["enabled"]
            return self.send_json(200, {"id": sid, "enabled": state})

        if p == "/api/host/stop":
            with LOCK:
                SHARES.clear()
            return self.send_json(200, {"ok": True, "sharing_enabled": False})

        if p == "/api/host/list":
            with LOCK:
                snapshot = [dict(s) for s in SHARES.values()]
            shares = [public_share(s) for s in snapshot]
            return self.send_json(200, {"shares": shares})

        self.send_json(404, {"error": "not found"})

    def do_OPTIONS(self):
        self.send_response(405)
        self.end_headers()


# ---------- helpers ----------

def encode_rel(rel):
    return base64.urlsafe_b64encode(rel.encode("utf-8", "surrogateescape")).decode().rstrip("=")


def decode_rel(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]*", token):
        return None
    try:
        return base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "surrogateescape")
    except ValueError:
        return None


class Server(ThreadingHTTPServer):
    request_queue_size = 64
    allow_reuse_address = os.name != "nt"  # on Windows, reuse lets two servers share a port

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, address):
        if not SLOTS.acquire(timeout=5):
            return self.shutdown_request(request)
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            SLOTS.release()


def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    try:  # route-based detection, no traffic sent
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


def run_manual_console():
    """Optional console loop so the host can manage shares without the web UI."""
    print("Console commands: add <path>, list, remove <id>, stop, quit")
    while True:
        try:
            line = input("dragon> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        if cmd == "add" and arg:
            sid, err = add_share(arg.strip('"'))
            print(f"added {sid}" if sid else f"error: {err}")
        elif cmd == "list":
            with LOCK:
                for s in SHARES.values():
                    print(s["id"], s["kind"], "enabled" if s["enabled"] else "disabled", s["root"])
        elif cmd == "remove" and arg:
            with LOCK:
                print("removed" if SHARES.pop(arg.strip(), None) else "unknown id")
        elif cmd == "stop":
            with LOCK:
                SHARES.clear()
            print("sharing stopped")
        elif cmd in ("quit", "exit"):
            break
        else:
            print("unknown command")


def port_answering(port):
    """True if something already accepts connections on this port on this PC."""
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


def print_banner(port, ips, tunnel_enabled):
    bar = "=" * 40
    say(bar)
    say("          NEXSHARE SERVER")
    say(bar)
    say("")
    say(f"[OK] Local server connected: http://localhost:{port}")
    say("")
    say("LOCAL ACCESS:")
    say(f"http://localhost:{port}")
    for ip in ips:
        say(f"http://{ip}:{port}   (other devices on your network)")
    say("")
    say("PUBLIC ACCESS:")
    say("starting Cloudflare Tunnel..." if tunnel_enabled else "disabled (--no-tunnel)")
    say("")
    say("Host token (paste it on the Host tab, this PC only):")
    say(f"  {TOKEN}")
    say("Security: LAN and public access are NOT authentication. Anyone who can reach")
    say("the address can download the items you approved. The public link is an")
    say("experimental Cloudflare Quick Tunnel, not a production security guarantee.")
    say("")
    say("Press CTRL+C to stop NexShare.")
    say(bar)
    say("Copyright (c) 2026 NexShare. Developed and owned by Divyanshu Pandey. All rights reserved.")
    say("https://i-am-divyanshu.netlify.app/")


def main():
    global ALLOW_REMOTE_HOST_MGMT, TUNNEL
    ap = argparse.ArgumentParser(description="NexShare: host-controlled file sharing with an automatic Cloudflare Tunnel")
    ap.add_argument("--bind", default="0.0.0.0", help="interface to bind (default 0.0.0.0 = other devices on the LAN can connect)")
    ap.add_argument("--local-only", action="store_true", help="bind to 127.0.0.1 only: this PC only, no LAN access")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port to use (default {DEFAULT_PORT})")
    ap.add_argument("--no-tunnel", action="store_true", help="do not start the Cloudflare public tunnel")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser on start")
    ap.add_argument("--add", action="append", default=[], metavar="PATH",
                    help="approve a file or folder at startup (repeatable)")
    ap.add_argument("--allow-remote-host", action="store_true",
                    help="allow host-management from LAN clients (still needs token; never via the public tunnel)")
    args = ap.parse_args()
    ALLOW_REMOTE_HOST_MGMT = args.allow_remote_host
    bind = "127.0.0.1" if args.local_only else args.bind

    for p in args.add:
        sid, err = add_share(p)
        say(f"[startup] {'added' if sid else 'skipped'} {p}{'' if sid else ' - ' + err}")

    port = args.port
    if port_answering(port):
        sys.exit(f"ERROR: port {port} is already in use by another program (maybe an older NexShare window).\n"
                 f"Close it, or start on another port:  python server.py --port 8790")
    try:
        server = Server((bind, port), Handler)
    except OSError as e:
        sys.exit(f"ERROR: could not open port {port} on {bind} ({e.strerror or e}).\n"
                 f"Close the program using it, or start on another port:  python server.py --port 8790")

    # cloudflared must reach us over loopback, or over the specific address we bound to
    tunnel_target = "127.0.0.1" if bind in ("0.0.0.0", "::", "") else bind
    TUNNEL = TunnelManager(f"http://{tunnel_target}:{port}", enabled=not args.no_tunnel)
    atexit.register(TUNNEL.stop)  # safety net if the normal shutdown path is skipped

    signal.signal(signal.SIGTERM, signal.default_int_handler)
    serve_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.5},
                                    name="http-server", daemon=True)
    try:
        serve_thread.start()  # local server first, then the tunnel
        print_banner(port, local_ips(), tunnel_enabled=not args.no_tunnel)
        TUNNEL.start()
        if not args.no_browser:
            threading.Timer(0.5, webbrowser.open, (f"http://localhost:{port}/",)).start()
        while serve_thread.is_alive():
            time.sleep(0.5)
    except KeyboardInterrupt:
        say("\nShutting down NexShare...")
    finally:
        TUNNEL.stop()
        server.shutdown()
        server.server_close()
        remove_url_file()
        say("NexShare stopped.")


if __name__ == "__main__":
    main()
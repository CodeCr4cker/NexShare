"""
DRAGON SHARE - host-controlled LAN file sharing server.

Only items explicitly approved by the host are reachable by clients.
Clients never send or receive filesystem paths; they use opaque IDs.
"""

import argparse
import errno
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
import socket
import sys
import threading
import time
import uuid
import webbrowser
from http import HTTPStatus
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, unquote, quote

APP_NAME = "DRAGON SHARE"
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
    """Host mgmt requires the startup token. Localhost is also allowed only with token."""
    provided = handler.headers.get("X-Host-Token", "")
    if not secrets.compare_digest(provided.encode(), TOKEN.encode()):
        return False
    if not ALLOW_REMOTE_HOST_MGMT and not is_localhost(handler.client_address[0]):
        return False
    return True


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
    out = list(fd.askopenfilenames(title='DRAGON SHARE - choose files'))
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


# ---------- HTTP handler ----------

class Handler(BaseHTTPRequestHandler):
    server_version = "DragonShare/1.1"
    sys_version = ""
    timeout = 60

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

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
        """Block DNS rebinding and cross-site POSTs."""
        host = self.headers.get("Host")
        if host is None:  # non-browser HTTP/1.0 client
            return self.headers.get("Origin") is None
        try:
            name = (urlparse("//" + host).hostname or "").rstrip(".")
        except ValueError:
            return False
        me = socket.gethostname().lower()
        if name not in ("localhost", me, me + ".local"):
            try:
                ipaddress.ip_address(name)
            except ValueError:
                return False
        origin = self.headers.get("Origin")
        return self.command != "POST" or origin is None or origin.lower() == "http://" + host.lower()

    def guard(self, route):
        try:
            if not self.valid_host():
                return self.send_json(403, {"error": "untrusted Host or Origin; use the server's IP address"})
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
        if p.startswith("/api/file/"):
            return self.api_file(p[len("/api/file/"):], url.query)
        if p.startswith("/api/"):
            return self.send_json(404, {"error": "not found"})
        self.send_json(404, {"error": "not found"})

    def api_state(self):
        with LOCK:
            snapshot = [dict(s) for s in SHARES.values()]
        shares = [public_share(s) for s in snapshot]
        # Clients receive no paths: strip root.
        clients = []
        for s in shares:
            c = {k: v for k, v in s.items()}
            clients.append(c)
        ips = local_ips()
        self.send_json(200, {
            "app": APP_NAME, "port": self.server.server_address[1],
            "server_ips": ips, "uptime": int(time.time() - STARTED),
            "sharing_enabled": any(s["enabled"] for s in shares),
            "shares": [s for s in clients if s["enabled"]],
            "host_mode": is_localhost(self.client_address[0]),
        })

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
            return self.send_json(403, {"error": "host controls only work from http://localhost on the server PC"
                                        if ok else "wrong or missing host token"})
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


def main():
    global ALLOW_REMOTE_HOST_MGMT
    ap = argparse.ArgumentParser(description="DRAGON SHARE host-controlled server")
    ap.add_argument("--bind", default="0.0.0.0", help="interface to bind (default 0.0.0.0)")
    ap.add_argument("--port", type=int, help=f"default {DEFAULT_PORT}, or the next free port")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser on start")
    ap.add_argument("--add", action="append", default=[], metavar="PATH",
                    help="approve a file or folder at startup (repeatable)")
    ap.add_argument("--allow-remote-host", action="store_true",
                    help="allow host-management requests from non-localhost (still needs token)")
    args = ap.parse_args()
    ALLOW_REMOTE_HOST_MGMT = args.allow_remote_host

    for p in args.add:
        sid, err = add_share(p)
        print(f"[startup] {'added' if sid else 'skipped'} {p}{'' if sid else ' - ' + err}")

    probes = ("127.0.0.1", "::1") if args.bind in ("0.0.0.0", "::", "") else (args.bind,)

    def answering(port):
        for addr in probes:
            try:
                socket.create_connection((addr, port), timeout=0.5).close()
                return True
            except OSError:
                pass
        return False

    server = None
    for port in ([args.port] if args.port is not None else range(DEFAULT_PORT, DEFAULT_PORT + 10)):
        if not answering(port):
            try:
                server = Server((args.bind, port), Handler)
                break
            except OSError as e:
                if e.errno not in (errno.EADDRINUSE, errno.EACCES, 10048, 10013):
                    raise
        print(f"Port {port} is already in use by another program.")
    if not server:
        sys.exit("ERROR: DRAGON SHARE did not start. Close the other server or use --port with a free number.")
    args.port = server.server_address[1]
    ips = local_ips()
    print("=" * 60)
    print(f" {APP_NAME} running on port {args.port}")
    for ip in ips or ["<server-lan-ip>"]:
        print(f" Clients open:  http://{ip}:{args.port}/")
    print(f" Host token:    {TOKEN}")
    print(" Host page: open http://localhost:%d/ and paste the token" % args.port)
    print(" Security: LAN access is NOT authentication. Anyone on this network")
    print("           who can reach the port can download approved items.")
    print("=" * 60)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    if not args.no_browser:
        host = "localhost" if probes[0] == "127.0.0.1" else args.bind
        threading.Timer(0.5, webbrowser.open, (f"http://{host}:{args.port}/",)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

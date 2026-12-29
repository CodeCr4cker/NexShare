<!-- Copyright (c) 2026 NexShare. Developed and owned by Divyanshu Pandey. All rights reserved. https://i-am-divyanshu.netlify.app/ -->

# NexShare

Host-controlled file sharing over your local network, with an optional public link through a Cloudflare Quick Tunnel. One command starts both.

> **Note:** the public link is **on by default**. Anyone who has it can download every item you approve. Use `--no-tunnel` for LAN-only sharing.

## Features

- Only files and folders approved by the host can be reached
- Nested folder browsing, search, type filter, sorting, grid and list views
- Preview, download, favorites and copyable links
- Token-protected Host page to add, enable, disable and remove items
- Automatic public `https://….trycloudflare.com` link with reconnect

Client devices cannot upload files.

## Requirements

- Python 3 (standard library only, no pip packages)
- `cloudflared`, for the public link: at `C:\cloudflared\cloudflared.exe` or anywhere on PATH
- Tkinter, for the file and folder picker (Kali: `sudo apt install python3-tk`)
- A modern web browser

## Project files

| File | Purpose |
|---|---|
| `server.py` | Server and tunnel manager |
| `server.html` | Web interface |
| `start_windows.bat` | Windows launcher |
| `start_kali.sh` | Kali Linux launcher |

Keep these files in the same folder.

## Quick start

**Windows:** double-click `start_windows.bat`, or run:

```powershell
python server.py
```

**Kali Linux:**

```bash
sh start_kali.sh
```

The local server starts on port 8789 and the browser opens. The terminal shows the local addresses, the host token and, once connected, the public link. Without `cloudflared`, local sharing still works.

Press **Ctrl+C** to stop.

## How to share files

1. On the server PC, open `http://localhost:8789`.
2. Select the **Host** tab and paste the token from the terminal.
3. Add files or folders with the picker, or type their paths.
4. Give other people one of these links:
   - **Same network:** `http://<server-ip>:8789`
   - **Anywhere:** the public link shown in the terminal and on the page

Downloading does not need a token.

## Options

| Command | Effect |
|---|---|
| `python server.py` | LAN and public link |
| `python server.py --no-tunnel` | LAN only |
| `python server.py --local-only` | This PC only (no LAN, no public link) |
| `python server.py --port 8790` | Use another port (the tunnel follows it) |
| `python server.py --no-browser` | Do not open the browser |
| `python server.py --add PATH` | Share an item at startup (repeatable) |
| `python server.py --bind ADDRESS` | Listen on a specific interface |
| `python server.py --allow-remote-host` | Allow host controls from LAN devices with the token |

On Kali, use `python3` in place of `python`. The launchers accept the same options.

## Public link

- The address is random and changes each time the tunnel restarts.
- After a drop, NexShare retries after 3, 6, 12 seconds and so on, up to 60 seconds.
- The current link is saved in `tunnel_url.txt`, which is removed when the tunnel drops or NexShare shuts down normally.

## API

| Method | Route | Access |
|---|---|---|
| GET | `/api/state` | Visitors |
| GET | `/api/tunnel` | Visitors |
| GET | `/api/browse/<id>` | Visitors |
| GET | `/api/file/<id>` | Visitors |
| POST | `/api/host/list`, `add`, `pick`, `toggle`, `remove`, `stop` | Host token, local connection by default |

## Security

- LAN and public access are **not** authentication. Approve only what you are willing to share.
- Host controls are never available through the public link, even with the correct token.
- Host and Origin headers are validated to block DNS rebinding.
- Clients use opaque IDs. Path traversal and links leading outside a share are blocked.
- Public visitors are not shown your LAN IP addresses.
- LAN traffic is unencrypted HTTP. Cloudflare can see the content of requests sent through the public link.
- With `--allow-remote-host`, the token travels over your network unencrypted.
- Keep the terminal private: it shows the host token.
- Quick Tunnels are experimental and not meant for production use.

## Troubleshooting

| Message | What to do |
|---|---|
| `cloudflared.exe not found` | Install it in one of the locations under Requirements. |
| `cloudflared gave no public URL within 60s` | Check your internet connection and firewall. NexShare retries. |
| `[cloudflared] … ERR …` | Read cloudflared's error text on that line. |
| `RECONNECTING` | Wait. The new link will be different. |
| `port 8789 is already in use` | Close the old window, or use `--port 8790`. |
| `untrusted Host or Origin` | Open `http://localhost:8789` or copy the current public link. |
| `host controls are not available through the public link` | Use `http://localhost:8789` on the server PC. |
| Other LAN devices cannot connect | Check they share the network and allow Python through the firewall. |

## Known limitations

- Shared items are not saved after a restart, and old favorites stop working.
- The Windows cleanup that stops `cloudflared` when the window is closed is untested. Check Task Manager once after closing NexShare.

## Developer

NexShare is developed and owned by [Divyanshu Pandey](https://i-am-divyanshu.netlify.app/).

---
Copyright (c) 2026 NexShare. Developed and owned by Divyanshu Pandey. All rights reserved.

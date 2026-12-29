<!-- Copyright (c) 2026 NexShare. All rights reserved. -->

# NexShare
## One command for local server + Cloudflare public link

## Run it
```powershell
python server.py
```
That's it. The local server starts on port 8789, cloudflared is launched automatically, and the public
`https://….trycloudflare.com` URL is printed, saved to `tunnel_url.txt`, and shown in the page.
No second window, no copy/paste, no editing `valid_host()`.

Useful options:
| Command | Effect |
|---|---|
| `python server.py` | LAN + public link (default) |
| `python server.py --no-tunnel` | LAN only, no Cloudflare |
| `python server.py --local-only` | this PC only (binds 127.0.0.1), no LAN, no public link |
| `python server.py --port 8790` | use another port (the tunnel follows it) |
| `python server.py --no-browser` | do not open the browser |

Requirements: Python 3.x (standard library only, no pip packages), and `cloudflared`
either at `C:\cloudflared\cloudflared.exe` or anywhere on PATH.

## What changed
- **Tunnel manager.** Starts `cloudflared tunnel --no-autoupdate --url http://127.0.0.1:8789`, reads its
  output, and captures the `trycloudflare.com` URL. Restarts it automatically after a drop with backoff
  (3s, 6s, 12s … capped at 60s). Only one cloudflared process runs at a time.
- **No stale URLs.** The URL is trusted and displayed only while cloudflared is connected. It is removed
  on drop, on exit, and at startup.
- **Host/Origin validation rewritten.** No hardcoded hostname. Accepts `localhost`, `127.0.0.1`/`::1`,
  this PC's hostname and LAN addresses, and the one live tunnel hostname. Origin, when sent, must match
  the same host and port (https only for the tunnel). Everything else is refused, which blocks DNS rebinding.
- **Host controls are never available through the tunnel.** Cloudflare connects from 127.0.0.1, so the
  old "is it localhost?" test would have passed for public visitors. Proxied requests (CF-Ray,
  X-Forwarded-*, or the tunnel hostname) are now refused even with the correct token.
- **Public visitors don't see LAN IP addresses** in `/api/state`.
- **New endpoint `GET /api/tunnel`** returns `{status, url, retry_in}`. It contains no paths, tokens,
  or error text.
- **Frontend.** A "Public: …" indicator in the header, a "Public link" card with a Copy button, and a
  toast when the link goes live or drops. The URL is never hardcoded.
- **Port.** Default is 8789. If it's busy you get a clear error with the command to use another port
  (the old code moved on to the next free port, up to 8798).
- **Shutdown.** Ctrl+C stops the tunnel, closes the HTTP server, and removes `tunnel_url.txt`.
- **Orphan protection.** Windows: cloudflared is placed in a Job Object set to kill it when Python exits,
  including closed windows and crashes. Linux: the kernel is told to kill cloudflared if the server dies,
  including `kill -9`. The Linux behavior was tested. The Windows Job Object code could not be run in the
  test environment, so please confirm it on your PC: after closing the NexShare window, check that
  `cloudflared.exe` is gone from Task Manager.

Preserved unchanged: all file-sharing routes, approved-item selection, opaque IDs, path-escape and
symlink protections, CSRF protection via the custom token header, and the token-gated Host page.

## Troubleshooting Cloudflare
| Terminal says | Meaning / fix |
|---|---|
| `cloudflared.exe not found` | Put it at `C:\cloudflared\cloudflared.exe` or add its folder to PATH. Local access still works. |
| `no public URL from cloudflared within 60s` | Usually a network or firewall issue. The app retries automatically. |
| `[cloudflared] … ERR …` | The line after `[cloudflared]` is cloudflared's own error text. Search for it. |
| `RECONNECTING … Retrying in Ns` | Internet dropped or Cloudflare restarted the tunnel. Wait; it reconnects with a new URL. |
| `port 8789 is already in use` | Close the old NexShare window, or run `python server.py --port 8790`. |
| Public page shows "untrusted Host or Origin" | The link is from an old session. Copy the current link from the page. |
| Host tab says "not available through the public link" | Host controls work only at `http://localhost:8789` on the server PC. |

## Security considerations
- The public link is a **Quick Tunnel**: experimental, with a random hostname that changes every
  time. Anyone with the link can download every approved item while the tunnel is up. Approve only
  what you want public, and stop sharing (or use `--no-tunnel`) when you're done.
- Anyone on your LAN who can reach the port can also download approved items. LAN access is not
  authentication.
- The host token is printed once in the terminal. It is never sent to public responses and never
  written to a file. Keep the terminal private.
- Host controls require the token AND a direct local connection. The tunnel never grants them.
- `tunnel_url.txt` contains only the current public URL. Delete it if you don't want that on disk.
- Traffic between Cloudflare and your PC is encrypted, but Cloudflare can see the content of requests
  passing through its edge.

---
Copyright (c) 2026 NexShare. All rights reserved.

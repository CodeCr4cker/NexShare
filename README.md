# NexShare

Host-controlled file sharing over your local network. Run the server on a Windows or Kali Linux computer, choose what to share, and other devices download it from a web browser.

## Features

- Only files and folders approved by the host are reachable
- Nested folder browsing, search, type filter, sorting, grid and list views
- Preview for images, video, PDF and text files
- Downloads with HTTP Range support, so they can resume
- Favorites and copyable file links
- Host panel to add, enable, disable and remove shared items

NexShare does **not** support uploading from client devices.

## Requirements

- Python 3 (no third-party packages)
- Tkinter, for the folder and file picker (on Kali: `sudo apt install python3-tk`)
- A modern web browser

## Project files

| File | Purpose |
|---|---|
| `dragon_share_server.py` | Backend and HTTP server |
| `server.html` | Web interface |
| `start_windows.bat` | Windows launcher |
| `start_kali.sh` | Kali Linux launcher |

Keep all files in the same folder.

## Quick start

**Windows:** double-click `start_windows.bat`, or run:

```powershell
py dragon_share_server.py
```

**Kali Linux:**

```bash
sh start_kali.sh
```

The browser opens automatically. If port 8789 is busy, the server uses the next free port (up to 8798) and prints the address.

## Usage

**Host (server computer)**

1. Open `http://localhost:8789/`.
2. Select the **Host** tab and paste the token printed in the terminal.
3. Add files or folders with the picker, or type their paths.

**Clients (other devices)**

Open `http://<server-ip>:8789/` on the same network. The terminal shows the address. No token is needed to download.

Press **Ctrl+C** in the terminal to stop the server.

## Command-line options

| Option | Description |
|---|---|
| `--port N` | Use a specific port |
| `--bind ADDRESS` | Interface to listen on (default `0.0.0.0`) |
| `--add PATH` | Share a file or folder at startup (repeatable) |
| `--no-browser` | Do not open the browser |
| `--allow-remote-host` | Allow host controls from other devices (token still required) |

## API

| Method | Route | Access |
|---|---|---|
| GET | `/api/state` | Anyone on the network |
| GET | `/api/browse/<id>` | Anyone on the network |
| GET | `/api/file/<id>` | Anyone on the network |
| POST | `/api/host/list`, `add`, `pick`, `toggle`, `remove`, `stop` | Host token |

## Security

- Anyone who can reach the server can download enabled items.
- Traffic is plain HTTP and is not encrypted. Use trusted networks only, and never expose the port to the internet.
- Keep the host token private. It changes on every restart.
- Clients use opaque IDs, and path traversal and links leading outside a share are blocked.

## Troubleshooting

| Problem | Solution |
|---|---|
| `/api/state` returns "File not found" | Another server is on that port. Use the address NexShare prints. |
| Page says it was opened as a file | Start the server and open the `http://` address. |
| Other devices cannot connect | Check they are on the same network and allow Python through the firewall. |
| Host controls are refused | Use `http://localhost` on the server computer with the current token. |

## Known limitations

- Shared items are not saved between restarts.
- Favorites stop working after a restart because item IDs change.

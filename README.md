# Huawei DG8045 Control Center

A self-contained, zero-dependency local web dashboard & device controller for your **Huawei DG8045** router (`http://127.0.0.1:8787`).

## Features
- **Gentle Auto-Polling + Manual Refresh:** Polls the router every 1–5 minutes (default 3 min) in the background into SQLite (`data/monitor.db`) with a single-flight lock and an instant **Refresh Now** button (8s cooldown).
- **Drop & Reboot Watchdog:** Tracks Router Boot Uptime vs. WAN Session Uptime, IP rotations, `ERROR_IDLE_DISCONNECT`, and `2010-01-01` power-cycle reboots.
- **Interactive Local Charts:** Self-contained SVG throughput (↓/↑ Mbps) & Wi-Fi RX Discard % charts (`6h / 24h / 7d`)—works offline even when WAN is down.
- **Config Drift Guard:** Checks your tuned stability profile (`AlwaysOn`, WAN/LAN IPv6 off, `1.1.1.1`/`8.8.8.8` DNS, 7-day lease, Ch `1` / `20 MHz` / `g/n`) and offers 1-click **Repair Drift**.
- **Device Controls:**
  - **Static IP Reservations:** Pin/unpin MAC → IP bindings (`ntwk/lan_ipaddressreserve`).
  - **Wi-Fi MAC Access Control:** 1-click Block/Unblock Wi-Fi MACs or switch Blocklist/Allowlist mode (`ntwk/wlanfilter`).
  - **Parental Control Schedules:** Daily internet access time rules per MAC (`ntwk/macfilter`).
  - **URL Blocker:** Block domains (`ntwk/urlfilter`).
  - **2.4 GHz Radio Quick-Tune:** Adjust channel, width, mode, and TX power.
  - **Friendly Device Labels:** Rename any device locally in SQLite.
- **Smart Log Viewer:** Categorizes `system/loginfo` into `Important`, `Drops & Reboots`, `Devices`, `CWMP / ISP`, `Security`, and `All`.

## Documentation
- **[Huawei DG8045 API & Automation Guide](docs/API_GUIDE.md)** — Full technical reference covering HTTPS/Schannel TLS, RSA PKCS#1 v1.5 + CSRF login, endpoint discovery, session-drop gotchas, log parsing, safe `POST` schemas, and 24h stability checks.

## Quick Start
Run from PowerShell:

```powershell
.\start.ps1
```

Or run the server directly:

```powershell
python server.py
```

Then open **http://127.0.0.1:8787** in your browser.

> **Security:** The server binds strictly to `127.0.0.1` (your PC only). Credentials are stored locally in `data/config.json` (git-ignored) and never returned in API responses.

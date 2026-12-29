# Huawei DG8045 Router API Automation Guide (For AI Agents)

A step-by-step, reproducible guide for authenticating with, inspecting, pulling logs from, and safely configuring a **Huawei DG8045 Home Gateway** (tested on firmware `V100R019C105B629 TEDATA`, Hardware `VER.A`, IP `192.168.1.1`) purely over its HTTPS JSON API—no browser required.

---

## 1. Discover the Router Gateway & Firmware

On Windows (without relying on CIM/WMI cmdlets which may be restricted in sandboxes):

```powershell
ipconfig /all
```

Look for `Default Gateway` under the active Wi-Fi or Ethernet adapter (typically `192.168.1.1`).

Probe HTTP:

```powershell
curl.exe -sS -i --max-time 5 http://192.168.1.1/
```

The DG8045 responds with `307` redirecting to `https://192.168.1.1/` using a **self-signed certificate** (use `-k` with `curl.exe`).

Fetch the login HTML to confirm model, firmware version, and menu layout:

```powershell
curl.exe -k -sS -i --max-time 10 https://192.168.1.1/
```

Look for:
- `<title>DG8045 Home Gateway DG8045</title>`
- `g_Menus` JSON array (lists every `/html/*_view.js` path)
- Four critical `<meta>` tags required for authentication:
  - `csrf_param`
  - `csrf_token`
  - `n` (RSA modulus, lowercase hex string)
  - `e` (RSA public exponent, typically `010001`)

---

## 2. TLS Gotcha on Windows / Python 3

Python's built-in `urllib` / OpenSSL 3+ can fail TLS handshake against the DG8045 with:

```text
ssl.SSLEOFError: [SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol
```

**Recommended workaround:** Use Windows' built-in `curl.exe` (Schannel) via `subprocess.run`, passing `-k` and a persistent cookie jar (`-b cookies.txt -c cookies.txt`). This avoids all OpenSSL legacy TLS / cipher-suite issues with zero third-party dependencies.

---

## 3. Authentication Protocol (`POST /api/system/user_login`)

The login logic lives in `/js/user_login.js` and `/js/exember.js` (`Atp.SingleObjController.enc`).

### Exact Password Encryption Algorithm
1. Take the plaintext password string and UTF-8 encode it.
2. **Base64-encode** the password bytes into an ASCII string.
3. Split the Base64 string into chunks of up to **245 characters**.
4. For each chunk:
   - Pad using **RSA PKCS#1 v1.5 Type 2** padding (`0x00 || 0x02 || non-zero random bytes || 0x00 || chunk_utf8`) to length `k = (n.bit_length() + 7) >> 3`.
   - Encrypt with raw textbook RSA: `c = pow(m, e, n)`.
   - Convert `c` to lowercase hex; prepend `"0"` if odd length.
   - Retry padding if `len(hex_str) != len(n_hex)`.
5. Concatenate encrypted hex chunks.

### Login Request
- **URL:** `POST https://192.168.1.1/api/system/user_login`
- **Headers:**
  - `Content-Type: application/json;charset=UTF-8;enp`
  - `X-Requested-With: XMLHttpRequest`
  - `Referer: https://192.168.1.1/`
- **Body:**
  ```json
  {
    "csrf": {
      "csrf_param": "<from login HTML meta tag>",
      "csrf_token": "<from login HTML meta tag>"
    },
    "data": {
      "UserName": "<ROUTER_USERNAME>",
      "Password": "<RSA_ENCRYPTED_BASE64_PASSWORD_HEX>"
    }
  }
  ```

### Response Parsing (All `/api/*` Endpoints)
Every JSON API response is wrapped in an anti-JSON-hijacking prefix/suffix:

```text
while(1); /*{"csrf_param":"...","csrf_token":"...","errorCategory":"ok","level":2,...}*/
```

Strip leading `while(1); /*` and trailing `*/` before calling `json.loads()`. Always update your stored `csrf_param` and `csrf_token` from every API response that includes them.

- `errorCategory == "ok"` indicates success.
- `level: 2` is admin privileges (`1` = user, `4` = support).
- **Lockout warning:** The router enforces a 3-attempt lockout (`Three_time_err`). Verify your RSA padding implementation before retrying bad requests.

### Clean Logout
Always log out when finished:
- **URL:** `POST https://192.168.1.1/api/system/user_logout`
- **Body:** `{"csrf": {"csrf_param": "...", "csrf_token": "..."}, "data": {}}`

---

## 4. Reusable Python Client (`curl.exe` + Pure-Stdlib RSA)

```python
import base64
import json
import os
import re
import subprocess
import tempfile

ROUTER_URL = "https://192.168.1.1"


def pkcs1_v15_pad2(data: bytes, k: int) -> int:
    if len(data) > k - 11:
        raise ValueError("Data too long for RSA key")
    ps = bytearray()
    while len(ps) < k - len(data) - 3:
        b = os.urandom(1)
        if b != b"\x00":
            ps.extend(b)
    return int.from_bytes(b"\x00\x02" + bytes(ps) + b"\x00" + data, "big")


def rsa_encrypt_b64(plaintext: str, n_hex: str, e_hex: str) -> str:
    n = int(n_hex, 16)
    e = int(e_hex, 16)
    k = (n.bit_length() + 7) >> 3
    b64 = base64.b64encode(plaintext.encode("utf-8")).decode("ascii")
    out = ""
    for i in range(0, len(b64), 245):
        chunk = b64[i : i + 245].encode("utf-8")
        while True:
            c = pow(pkcs1_v15_pad2(chunk, k), e, n)
            h = format(c, "x")
            if len(h) % 2 == 1:
                h = "0" + h
            if len(h) == len(n_hex):
                out += h
                break
    return out


class RouterClient:
    def __init__(self, base_url=ROUTER_URL, cookie_file=None):
        self.base_url = base_url.rstrip("/")
        self.cookie_file = cookie_file or os.path.join(tempfile.gettempdir(), "dg8045_cookies.txt")
        self.csrf_param = ""
        self.csrf_token = ""
        self.rsa_n = ""
        self.rsa_e = ""

    def _curl(self, method: str, path: str, data=None, content_type=None, referer=None, xhr=True):
        cmd = [
            "curl.exe", "-k", "-sS", "--max-time", "15",
            "-b", self.cookie_file, "-c", self.cookie_file,
            "-X", method,
            "-H", "User-Agent: Mozilla/5.0",
        ]
        if xhr:
            cmd += ["-H", "X-Requested-With: XMLHttpRequest"]
        if referer:
            cmd += ["-H", f"Referer: {referer}"]
        if content_type:
            cmd += ["-H", f"Content-Type: {content_type}"]
        if data is not None:
            cmd += ["--data-raw", data]
        cmd += ["-w", "\n__HTTP_CODE__:%{http_code}", self.base_url + path]

        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"curl failed ({proc.returncode}): {proc.stderr.strip()}")
        body, code_str = proc.stdout.rsplit("\n__HTTP_CODE__:", 1)
        return int(code_str.strip()), body

    def _parse_json(self, raw: str):
        raw = raw.strip()
        if raw.startswith("while(1); /*"):
            raw = raw[len("while(1); /*"):]
        if raw.endswith("*/"):
            raw = raw[:-2]
        return json.loads(raw.strip()) if raw.strip() else None

    def fetch_page(self, path="/"):
        _, html = self._curl("GET", path, xhr=False)
        for name in ("csrf_param", "csrf_token", "n", "e"):
            m = re.search(rf'<meta\s+name="{name}"\s+content="([^"]*)"', html)
            if m:
                setattr(self, "rsa_n" if name == "n" else "rsa_e" if name == "e" else name, m.group(1))
        return html

    def login(self, username: str, password: str):
        if os.path.exists(self.cookie_file):
            os.remove(self.cookie_file)
        self.fetch_page("/")
        payload = {
            "csrf": {"csrf_param": self.csrf_param, "csrf_token": self.csrf_token},
            "data": {"UserName": username, "Password": rsa_encrypt_b64(password, self.rsa_n, self.rsa_e)},
        }
        return self.post("system/user_login", payload, content_type="application/json;charset=UTF-8;enp")

    def get(self, obj_name: str):
        code, raw = self._curl("GET", f"/api/{obj_name}", referer=self.base_url + "/html/advance.html")
        if code >= 400:
            return {"_http_error": code, "_body": raw[:300]}
        return self._parse_json(raw)

    def post(self, obj_name: str, payload: dict, content_type="application/json;charset=UTF-8"):
        _, raw = self._curl(
            "POST", f"/api/{obj_name}", data=json.dumps(payload),
            content_type=content_type, referer=self.base_url + "/",
        )
        res = self._parse_json(raw)
        if isinstance(res, dict) and res.get("csrf_param") and res.get("csrf_token"):
            self.csrf_param = res["csrf_param"]
            self.csrf_token = res["csrf_token"]
        return res

    def logout(self):
        return self.post("system/user_logout", {
            "csrf": {"csrf_param": self.csrf_param, "csrf_token": self.csrf_token},
            "data": {},
        })
```

---

## 5. How API Endpoints Were Discovered (Without Guessing)

Do **not** brute-force `/api/*` paths. Instead, follow the router's own JS dependency tree:

1. Read `g_Menus` from the login HTML (`/`). Each entry lists view files under `/html/*_view.js`:
   - `/html/device_info_view.js`
   - `/html/wan_setup_view.js`
   - `/html/lan_setup_view.js`
   - `/html/wlan_setup_view.js`
   - `/html/wlan_access_view.js`
   - `/html/log_view.js`
   - `/html/device_mngt_view.js`
   - `/html/diagnose_overview_view.js`
   - `/html/homenetwork_info_view.js`
   - `/html/network_service_view.js`
   - `/html/network_security_view.js`
   - `/html/wanuplinkmode_view.js`
2. Regex each view file for `'/js/*.js'` imports (`re.findall(r"""['"](/js/[^'"]+\.js)['"]""", body)`).
3. Fetch those `/js/*.js` controller files and regex for `objName`:
   ```python
   re.findall(r"""objName\s*:\s*['"]([^'"]+)['"]""", body)
   ```
4. Prepend `COMMON_JSON_PATH` (`/api/`, defined on line 1 of `/js/exember.js`).

---

## 6. Critical Session-Drop Gotcha

On this DG8045 firmware, **hitting any slow/unsupported endpoint that times out will kill/invalidate the session**, causing **every subsequent request to return HTTP `404`** until you log in again.

Known endpoints to **skip** during bulk GET dumps:
- `system/devicestatus` (times out)
- `system/logcfg` (times out)
- `ntwk/wlanpin` (times out)
- `/api/service/reboot.cgi` (action endpoint—never GET it!)
- `/api/service/restoredefcfg.cgi` (action endpoint—never GET it!)

If you ever see a sudden wall of `404` responses, it means the previous request timed out and dropped your session. Re-authenticate with `client.login(...)`.

---

## 7. Key Read-Only Endpoints & Retrieving Logs

All endpoints below are `GET /api/<endpoint>` with an authenticated session cookie.

### System Logs (Most Important for Drop Diagnosis)
- **`GET /api/system/loginfo`**
  Returns JSON with:
  - `LogContent`: newline-separated string of entries in format:
    ```text
    YYYY-MM-DD HH:MM:SS|Category|Severity|Message
    ```
  - `DisplayLevel`: e.g. `"Debug"`
  - `DisplayType`: integer

What to look for in `LogContent`:
- `ERROR_IDLE_DISCONNECT` → PPPoE idle timer dropping WAN (`PPPTrigger: OnDemand`).
- `2010-01-01 02:00:...` timestamps → router rebooted / lost power (clock resets until SNTP syncs).
- `DSL connection is inactive` / `active` → physical DSL/VDSL line drops.
- `SNTP sync success` → marks the moment the router finished booting and regained WAN.
- `CWMP` / `ACS` entries → ISP remote management (TR-069) check-ins.
- `Intrusion -> ...` / `DROP TCP/UDP SAMBA Request` → normal background internet port scans blocked by the firewall (not drops).

### Diagnostics & Status
| Endpoint | Purpose |
|---|---|
| `system/deviceinfo` | Model, firmware version, hardware version, `UpTime` (seconds) |
| `system/diagnose_device` | CPU %, memory usage, bootloader, release date |
| `system/diagnose_internet` | WAN access type (`VDSL`), link status, `DownMaxBitRate` / `UpMaxBitRate`, IPv4/IPv6 status & `Uptime`, DNS, gateway |
| `system/diagnose_lan` | Per-port Ethernet status, counters, errors/drops |
| `system/diagnose_wlan` | Connected Wi-Fi clients with RSSI, rate, bandwidth, TX/RX fail packets |
| `system/diagnose_wlan_basic?type=1` | Live 2.4 GHz channel, bandwidth, standard, SSID, encryption |
| `system/HostInfo` | All known LAN/Wi-Fi devices, MACs, IPs, lease remaining, IPv6 |
| `ntwk/wifi_info` | Aggregate Wi-Fi TX/RX bytes, packets, discards, and errors |
| `ntwk/wan` | Full config for all WAN interfaces (including `PPPTrigger`, `PPPIdletime`, `IPv6Enable`) |
| `ntwk/wan_st` | Per-WAN packet/byte/error counters |
| `ntwk/link` | Underlying ATM/PTM/VLAN link objects (`LowerLayer` referenced by `ntwk/wan`) |
| `ntwk/lan_server` | DHCP pool, lease time, `dnsmode`, `DNSServerone`, `DNSServertwo` |
| `ntwk/WlanBasic` | Full 2.4 GHz Wi-Fi config (includes `ID`, channel, bandwidth, power, WMM, security) |
| `ntwk/wlanradio` | Radio enable flags (`Enable2G`, confirms if 5 GHz hardware exists) |
| `ntwk/wlanwps` | WPS state (`WpsEnable`) |
| `ntwk/sntp` | NTP servers, timezone, sync status |
| `ntwk/firewall` | Firewall level (`Low`/`High`/`Disable`) & flood/ARP protections |
| `ntwk/dmz` | DMZ status |
| `ntwk/lan_upnp` | UPnP status |
| `ntwk/macfilter` | MAC filtering rules |

---

## 8. How to Safely Modify Configuration (Exact POST Schemas)

Before editing any endpoint, read its corresponding `/js/*.js` file to verify field names and validation rules. Back up the original GET JSON first.

### A. Fix WAN Idle Disconnect & Disable Unused IPv6 (`POST /api/ntwk/wan`)

- **Content-Type:** `application/json;charset=UTF-8;enp`
- **Action:** `"update"`
- **Critical safety rule:** **Omit the `Password` field** from the payload (`wan_data.pop("Password", None)`) so you do not overwrite the stored PPPoE password with the masked placeholder `"********"`.
- **Required extra fields** (per `/js/wan.js`):
  - `EncodeUsername: true` and URL-encode `Username`
  - `EncodePPPoEServiceName: true` and URL-encode `PPPoEServiceName`
  - `linkdata`: matching object from `GET /api/ntwk/link` where `link["ID"] == wan["LowerLayer"]`

Example payload:
```json
{
  "csrf": {"csrf_param": "...", "csrf_token": "..."},
  "action": "update",
  "data": {
    "...all fields from GET ntwk/wan entry EXCEPT Password...": "...",
    "PPPTrigger": "AlwaysOn",
    "PPPIdletime": 0,
    "IPv6Enable": false,
    "EncodeUsername": true,
    "Username": "<url-encoded-username>",
    "EncodePPPoEServiceName": true,
    "PPPoEServiceName": "",
    "linkdata": {"...matching entry from ntwk/link...": "..."}
  }
}
```

Expected response: `{"errcode": 0, ...}`.

> **Firmware quirk:** After saving, the active VDSL WAN connection may display as `INTERNET_TR069_R_PTM5` instead of `INTERNET_TR069_R_VID`, and `PPPIdletime` may still read `600` internally—the firmware ignores `PPPIdletime` when `PPPTrigger` is `"AlwaysOn"`.

### B. Set Fast Custom DNS via DHCP (`POST /api/ntwk/lan_server`)

- **Content-Type:** `application/json;charset=UTF-8`
- **Body:** Copy the object from `GET /api/ntwk/lan_server` and override:
  - `dnsmode`: `"false"` (string, enables manual DNS)
  - `DNSServerone`: `"1.1.1.1"`
  - `DNSServertwo`: `"8.8.8.8"`

```json
{
  "csrf": {"csrf_param": "...", "csrf_token": "..."},
  "data": {
    "...all fields from GET ntwk/lan_server...": "...",
    "dnsmode": "false",
    "DNSServerone": "1.1.1.1",
    "DNSServertwo": "8.8.8.8"
  }
}
```

Expected response: `{"errcode": 0, ...}`.

### C. Optimize 2.4 GHz Wi-Fi Channel & Bandwidth (`POST /api/ntwk/WlanBasic`)

- **Content-Type:** `application/json;charset=UTF-8`
- **Action:** `"SendSettings"` (from `/js/wlan.js`)
- Apply Wi-Fi changes **last** in your script, as the radio briefly restarts.
- Lock to a non-overlapping channel (`1`, `6`, or `11`) and `20` MHz bandwidth (`nbw: "20"`) for maximum stability.
- This endpoint does **not** alter SSID, password, or WPA2 encryption.

```json
{
  "csrf": {"csrf_param": "...", "csrf_token": "..."},
  "action": "SendSettings",
  "data": {
    "config2g": {
      "ID": "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.",
      "country": "EG",
      "power": 100,
      "mode": "b/g/n",
      "channel": 1,
      "wmm": true,
      "nmcs": "auto",
      "nbw": "20",
      "ngi": "long"
    }
  }
}
```

Expected response: `{"errcode": 0, ...}`.

*(Optional pre-check on Windows: run `netsh wlan show networks mode=bssid` to see which nearby channels are occupied.)*

---

## 9. Verification Checklist

After applying changes:
1. Re-login and query `ntwk/wan`, `system/diagnose_internet`, `ntwk/lan_server`, and `ntwk/WlanBasic` to confirm every setting persisted and WAN `ConnectionStatus` is `"Connected"`.
2. Run a connectivity test from the host:
   ```powershell
   ping -n 3 1.1.1.1
   ```
3. Confirm `0% packet loss`.
4. Call `logout()` to close the admin session cleanly.

---

## 10. Quick Summary of Common DG8045 Issues & Fixes

| Symptom | Where to Check | Typical Fix |
|---|---|---|
| Periodic drops / `ERROR_IDLE_DISCONNECT` in logs | `system/loginfo` + `ntwk/wan` | Set `PPPTrigger` to `"AlwaysOn"` |
| IPv6 stuck in `"Connecting"` | `system/diagnose_internet` + `ntwk/wan` | Set `IPv6Enable` to `false` if ISP is IPv4-only |
| High Wi-Fi discards / Auto-channel picking 7 | `ntwk/wifi_info` + `system/diagnose_wlan_basic?type=1` | Lock `channel` to `1`, `6`, or `11` and `nbw` to `"20"` |
| Slow evening browsing / DNS lag | `ntwk/lan_server` | Set `dnsmode: "false"`, DNS `1.1.1.1` / `8.8.8.8` |
| Router clock resets to `2010-01-01 02:00:xx` | `system/loginfo` | Full reboot / power cycle — check power adapter, outlet, ventilation, or ISP/TR-069 push |
| Admin password equals Wi-Fi password | `ntwk/WlanBasic` (`WpaPreSharedKey`) | Recommend changing the `admin` password separately |

---

## 11. Follow-Up Stability & Log Check (Run 24h+ Later)

Use this read-only check later to confirm whether `ERROR_IDLE_DISCONNECT` drops are gone, whether the router rebooted (`2010-01-01` timestamps), and that all applied settings remained persisted.

### Quick Check Script (`check_stability.py`)

Save alongside `router_client.py` (the `RouterClient` class from Section 4) and run with `python check_stability.py`:

```python
import os
import sys
import getpass

sys.path.insert(0, os.path.dirname(__file__))
import router_client

password = os.environ.get("ROUTER_PASS") or getpass.getpass("Router admin password: ")
c = router_client.RouterClient()
res = c.login("admin", password)
assert res.get("errorCategory") == "ok", f"Login failed: {res}"

info = c.get("system/deviceinfo")
diag = c.get("system/diagnose_internet")
wifi = c.get("ntwk/wifi_info")
log = c.get("system/loginfo")
wans = c.get("ntwk/wan")
ls = c.get("ntwk/lan_server")
d6 = c.get("ntwk/lan_dhcp6s")
ra = c.get("ntwk/lan_radvd")
w2g = c.get("ntwk/WlanBasic")[0]

print(f"Device UpTime: {info.get('UpTime', 0) / 3600:.2f} hours")
print(f"WAN Uptime:    {diag.get('Uptime', 0) / 3600:.2f} hours ({diag.get('ConnectionStatus')}, {diag.get('ExternalIPAddress')})")
print(f"WAN Rate:      {diag.get('DownMaxBitRate')} Mbps down / {diag.get('UpMaxBitRate')} Mbps up")
print(f"WAN IPv6:      Enable={diag.get('X_IPv6Enable')} Status={diag.get('X_IPv6ConnectionStatus')}")

active_wan = next((w for w in wans if w.get("ConnectionStatus") == "Connected"), {})
print(f"WAN Trigger:   {active_wan.get('Name')} -> {active_wan.get('PPPTrigger')}")
print(f"LAN DHCP:      dnsmode={ls.get('dnsmode')} DNS={ls.get('DNSServerone')},{ls.get('DNSServertwo')} Lease={ls.get('DHCPLeaseTime')}s")
print(f"LAN IPv6:      DHCPv6={d6.get('DHCPServerEnable')} RADVD={ra.get('RouterAdvertisementEnable')}")
print(f"Wi-Fi 2.4G:    SSID={w2g.get('WifiSsid')} Ch={w2g.get('Channel')} BW={w2g.get('X_Wlan11NBWControl')} Mode={w2g.get('WlanStandard')}")

if isinstance(wifi, list) and wifi:
    w0 = wifi[0]
    rx_pkt = w0.get("receivepacket", 0) or 1
    rx_disc = w0.get("receivediscard", 0)
    print(f"Wi-Fi Stats:   rx={rx_pkt}, rx_discard={rx_disc} ({rx_disc / rx_pkt * 100:.2f}%)")

lines = (log.get("LogContent") or "").splitlines()
interesting = [
    ln for ln in lines
    if any(k in ln for k in [
        "ERROR_IDLE_DISCONNECT",
        "DSL connection is inactive",
        "DSL connection is active",
        "2010-01-01 02:00",
        "SNTP sync success",
        "disconnected",
    ])
    and "Wireless" not in ln  # skip normal phone Wi-Fi roaming events
]
print(f"\nFound {len(interesting)} WAN/DSL/reboot log events:")
for ln in interesting[:40]:
    print(" ", ln)

c.logout()
```

### How to Read the Results
- **Good:** `Device UpTime` and `WAN Uptime` are both high (e.g., `24+ hours`) and close to each other, **zero** `ERROR_IDLE_DISCONNECT` lines, and **zero** `2010-01-01 02:00` boot lines since the changes were applied.
- **If `ERROR_IDLE_DISCONNECT` reappears:** Confirm `WAN Trigger` still reads `AlwaysOn` (check if the ISP pushed a config reset via TR-069/CWMP).
- **If `2010-01-01 02:00` reboots keep appearing:** The router is power-cycling or crashing—try a different wall outlet/power strip, inspect the power adapter, and ensure good ventilation.
- **If Wi-Fi `rx_discard` is still high:** Test switching 2.4 GHz `channel` from `1` to `6` or `11` after checking `netsh wlan show networks mode=bssid`.

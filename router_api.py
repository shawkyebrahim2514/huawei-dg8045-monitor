import base64
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
from typing import Any, Dict, List, Optional


def pkcs1_v15_pad2(data: bytes, k: int) -> int:
    if len(data) > k - 11:
        raise ValueError("Data too long for RSA key")
    ps = bytearray()
    while len(ps) < k - len(data) - 3:
        b = os.urandom(1)
        if b != b"\x00":
            ps.extend(b)
    em = b"\x00\x02" + bytes(ps) + b"\x00" + data
    return int.from_bytes(em, "big")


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


class DG8045Client:
    """Zero-dependency HTTPS JSON client for Huawei DG8045 using Windows curl.exe (Schannel)."""

    def __init__(self, base_url: str = "https://192.168.1.1", timeout: int = 12):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        fd, self.cookie_file = tempfile.mkstemp(prefix="dg8045_", suffix=".cookies")
        os.close(fd)
        self.csrf_param = ""
        self.csrf_token = ""
        self.rsa_n = ""
        self.rsa_e = ""
        self.logged_in = False

    def close(self):
        try:
            if self.logged_in:
                self.logout()
        finally:
            self.logged_in = False
            if os.path.exists(self.cookie_file):
                try:
                    os.remove(self.cookie_file)
                except OSError:
                    pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _curl(
        self,
        method: str,
        path: str,
        data: Optional[str] = None,
        content_type: Optional[str] = None,
        referer: Optional[str] = None,
        xhr: bool = True,
    ):
        cmd = [
            "curl.exe",
            "-k",
            "-sS",
            "--max-time",
            str(self.timeout),
            "-b",
            self.cookie_file,
            "-c",
            self.cookie_file,
            "-X",
            method,
            "-H",
            "User-Agent: Mozilla/5.0",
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

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creation_flags,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"curl failed ({proc.returncode}): {proc.stderr.strip()}")
        out = proc.stdout
        if "\n__HTTP_CODE__:" not in out:
            return 0, out
        body, code_str = out.rsplit("\n__HTTP_CODE__:", 1)
        return int(code_str.strip()), body

    @staticmethod
    def _parse_json(raw: str) -> Any:
        raw = raw.strip()
        prefix = "while(1); /*"
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
        if raw.endswith("*/"):
            raw = raw[:-2]
        raw = raw.strip()
        if not raw:
            return None
        return json.loads(raw)

    def fetch_page(self, path: str = "/") -> str:
        _, html = self._curl("GET", path, xhr=False)
        for name in ("csrf_param", "csrf_token", "n", "e"):
            m = re.search(rf'<meta\s+name="{name}"\s+content="([^"]*)"', html)
            if m:
                val = m.group(1)
                if name == "csrf_param":
                    self.csrf_param = val
                elif name == "csrf_token":
                    self.csrf_token = val
                elif name == "n":
                    self.rsa_n = val
                elif name == "e":
                    self.rsa_e = val
        return html

    def login(self, username: str, password: str) -> Dict[str, Any]:
        self.fetch_page("/")
        if not (self.csrf_param and self.csrf_token and self.rsa_n and self.rsa_e):
            raise RuntimeError("Router login page missing CSRF or RSA meta tags")
        enc_pw = rsa_encrypt_b64(password, self.rsa_n, self.rsa_e)
        payload = {
            "csrf": {"csrf_param": self.csrf_param, "csrf_token": self.csrf_token},
            "data": {"UserName": username, "Password": enc_pw},
        }
        res = self.post("system/user_login", payload, content_type="application/json;charset=UTF-8;enp")
        if not isinstance(res, dict) or res.get("errorCategory") != "ok":
            err = res.get("errorCategory") if isinstance(res, dict) else str(res)
            raise RuntimeError(f"Router login failed: {err}")
        self.logged_in = True
        return res

    def logout(self) -> Any:
        try:
            res = self.post(
                "system/user_logout",
                {
                    "csrf": {"csrf_param": self.csrf_param, "csrf_token": self.csrf_token},
                    "data": {},
                },
            )
            self.logged_in = False
            return res
        except Exception:
            self.logged_in = False
            return None

    def get(self, obj_name: str) -> Any:
        code, raw = self._curl("GET", f"/api/{obj_name}", referer=self.base_url + "/html/advance.html")
        if code >= 400:
            return {"_http_error": code}
        return self._parse_json(raw)

    def post(self, obj_name: str, payload: Dict[str, Any], content_type: str = "application/json;charset=UTF-8") -> Any:
        _, raw = self._curl(
            "POST",
            f"/api/{obj_name}",
            data=json.dumps(payload),
            content_type=content_type,
            referer=self.base_url + "/html/advance.html",
        )
        res = self._parse_json(raw)
        if isinstance(res, dict) and res.get("csrf_param") and res.get("csrf_token"):
            self.csrf_param = res["csrf_param"]
            self.csrf_token = res["csrf_token"]
        return res

    def _csrf(self) -> Dict[str, str]:
        return {"csrf_param": self.csrf_param, "csrf_token": self.csrf_token}

    # -------------------- High-level read snapshot --------------------

    def fetch_full_snapshot(self) -> Dict[str, Any]:
        """Collect all fast, safe diagnostic & control endpoints in a single session."""
        data: Dict[str, Any] = {}
        endpoints = {
            "deviceinfo": "system/deviceinfo",
            "diagnose_device": "system/diagnose_device",
            "diagnose_internet": "system/diagnose_internet",
            "diagnose_lan": "system/diagnose_lan",
            "diagnose_wlan": "system/diagnose_wlan",
            "diagnose_wlan_basic": "system/diagnose_wlan_basic?type=1",
            "hosts": "system/HostInfo",
            "loginfo": "system/loginfo",
            "wan": "ntwk/wan",
            "wan_st": "ntwk/wan_st",
            "lan_server": "ntwk/lan_server",
            "lan_dhcp6s": "ntwk/lan_dhcp6s",
            "lan_radvd": "ntwk/lan_radvd",
            "lan_reservations": "ntwk/lan_ipaddressreserve",
            "wlan_basic": "ntwk/WlanBasic",
            "wifi_info": "ntwk/wifi_info",
            "wlan_wps": "ntwk/wlanwps",
            "wlan_filter": "ntwk/wlanfilter?frequency=2.4GHz",
            "mac_filter": "ntwk/macfilter",
            "url_filter": "ntwk/urlfilter",
            "firewall": "ntwk/firewall",
            "dmz": "ntwk/dmz",
            "upnp": "ntwk/lan_upnp",
            "sntp": "ntwk/sntp",
        }
        for key, ep in endpoints.items():
            try:
                data[key] = self.get(ep)
            except Exception as exc:
                data[key] = {"_error": str(exc)}
        return data

    # -------------------- Device & Router Controls --------------------

    def add_static_ip(self, mac: str, ip: str, enable: bool = True) -> Dict[str, Any]:
        mac_norm = mac.strip().upper()
        payload = {
            "csrf": self._csrf(),
            "action": "create",
            "data": {
                "ID": "",
                "Enable": bool(enable),
                "Chaddr": mac_norm,
                "Yiaddr": ip.strip(),
            },
        }
        return self.post("ntwk/lan_ipaddressreserve", payload)

    def update_static_ip(self, item_id: str, mac: str, ip: str, enable: bool = True) -> Dict[str, Any]:
        payload = {
            "csrf": self._csrf(),
            "action": "update",
            "data": {
                "ID": item_id,
                "Enable": bool(enable),
                "Chaddr": mac.strip().upper(),
                "Yiaddr": ip.strip(),
            },
        }
        return self.post("ntwk/lan_ipaddressreserve", payload)

    def delete_static_ip(self, item_id: str) -> Dict[str, Any]:
        payload = {
            "csrf": self._csrf(),
            "action": "delete",
            "data": {"ID": item_id},
        }
        return self.post("ntwk/lan_ipaddressreserve", payload)

    def update_wifi_mac_filter(self, enabled: bool, policy: int, macs: List[str]) -> Dict[str, Any]:
        """
        policy: 0 = Blocklist (Deny listed MACs), 1 = Allowlist (Allow only listed MACs).
        """
        cur = self.get("ntwk/wlanfilter?frequency=2.4GHz")
        if isinstance(cur, list) and cur:
            cur = cur[0]
        if not isinstance(cur, dict) or not cur.get("ID"):
            raise RuntimeError("Could not read current wlanfilter configuration")

        deduped = []
        seen = set()
        for m in macs:
            nm = m.strip().upper()
            if nm and nm not in seen:
                seen.add(nm)
                deduped.append({"MACAddress": nm})

        payload = {
            "csrf": self._csrf(),
            "data": {
                "config2g": {
                    "ID": cur["ID"],
                    "FrequencyBand": cur.get("FrequencyBand", "2.4GHz"),
                    "MACAddressControlEnabled": bool(enabled),
                    "MacFilterPolicy": int(policy),
                    "MacFilters": deduped,
                }
            },
        }
        return self.post("ntwk/wlanfilter?frequency=2.4GHz", payload)

    def toggle_wifi_block_mac(self, mac: str, block: bool) -> Dict[str, Any]:
        mac_norm = mac.strip().upper()
        cur = self.get("ntwk/wlanfilter?frequency=2.4GHz")
        if isinstance(cur, list) and cur:
            cur = cur[0]
        if not isinstance(cur, dict):
            raise RuntimeError("Failed to read Wi-Fi MAC filter")

        existing = [
            (x.get("MACAddress") if isinstance(x, dict) else str(x)).upper()
            for x in (cur.get("MACAddresses") or [])
        ]
        policy = int(cur.get("MacFilterPolicy", 0))
        enabled = bool(cur.get("MACAddressControlEnabled", False))

        if block:
            # Ensure Blocklist mode (policy=0) when blocking a device
            if not enabled:
                policy = 0
                existing = []
            if policy == 0:
                if mac_norm not in existing:
                    existing.append(mac_norm)
                enabled = True
            else:
                # Allowlist mode: blocking means removing from allowlist
                existing = [m for m in existing if m != mac_norm]
        else:
            if policy == 0:
                existing = [m for m in existing if m != mac_norm]
                if not existing:
                    enabled = False
            else:
                if mac_norm not in existing:
                    existing.append(mac_norm)

        return self.update_wifi_mac_filter(enabled=enabled, policy=policy, macs=existing)

    def create_mac_schedule(
        self,
        rule_name: str,
        macs: List[str],
        daily_from: str = "00:00",
        daily_to: str = "23:59",
        enable: int = 1,
    ) -> Dict[str, Any]:
        payload = {
            "csrf": self._csrf(),
            "action": "create",
            "data": {
                "ID": "",
                "RuleName": rule_name.strip()[:64],
                "Enable": int(enable),
                "TimeMode": "0",
                "DailyFrom": daily_from,
                "DailyTo": daily_to,
                "MondayFrom": daily_from,
                "MondayTo": daily_to,
                "TuesdayFrom": daily_from,
                "TuesdayTo": daily_to,
                "WednesdayFrom": daily_from,
                "WednesdayTo": daily_to,
                "ThursdayFrom": daily_from,
                "ThursdayTo": daily_to,
                "FridayFrom": daily_from,
                "FridayTo": daily_to,
                "SaturdayFrom": daily_from,
                "SaturdayTo": daily_to,
                "SundayFrom": daily_from,
                "SundayTo": daily_to,
                "Devices": [m.strip().upper() for m in macs if m.strip()],
                "Mondayenable": False,
                "Tuesdayenable": False,
                "Wednesdayenable": False,
                "Thursdayenable": False,
                "Fridayenable": False,
                "Saturdayenable": False,
                "Sundayenable": False,
            },
        }
        return self.post("ntwk/macfilter", payload)

    def delete_mac_schedule(self, rule_id: str) -> Dict[str, Any]:
        return self.post("ntwk/macfilter", {"csrf": self._csrf(), "action": "delete", "data": {"ID": rule_id}})

    def add_url_filter(self, url: str, macs: Optional[List[str]] = None) -> Dict[str, Any]:
        clean_macs = [m.strip().upper() for m in (macs or []) if m.strip()]
        payload = {
            "csrf": self._csrf(),
            "action": "create",
            "data": {
                "ID": "",
                "URL": urllib.parse.quote(url.strip(), safe=":/.-_"),
                "Status": 2,
                "Devices": clean_macs,
                "DevManual": len(clean_macs) > 0,
            },
        }
        return self.post("ntwk/urlfilter", payload)

    def delete_url_filter(self, rule_id: str) -> Dict[str, Any]:
        return self.post("ntwk/urlfilter", {"csrf": self._csrf(), "action": "delete", "data": {"ID": rule_id}})

    def update_wifi_radio(self, channel: int, bandwidth: str, mode: str, power: int = 100) -> Dict[str, Any]:
        wlist = self.get("ntwk/WlanBasic")
        if not isinstance(wlist, list) or not wlist:
            raise RuntimeError("Could not read WlanBasic")
        w2g = wlist[0]
        payload = {
            "csrf": self._csrf(),
            "action": "SendSettings",
            "data": {
                "config2g": {
                    "ID": w2g["ID"],
                    "country": w2g.get("RegulatoryDomain", "EG"),
                    "power": int(power),
                    "mode": mode,
                    "channel": int(channel),
                    "wmm": bool(w2g.get("WMMEnable", True)),
                    "nmcs": w2g.get("X_Wlan11NHtMcs", "auto"),
                    "nbw": bandwidth,
                    "ngi": w2g.get("X_Wlan11NGIControl", "long"),
                }
            },
        }
        return self.post("ntwk/WlanBasic", payload)

    def repair_drift(self) -> Dict[str, Any]:
        """Re-apply the recommended stability baseline without touching SSID or passwords."""
        results: Dict[str, Any] = {}

        # 1. WAN AlwaysOn + IPv6 off
        wans = self.get("ntwk/wan")
        links = self.get("ntwk/link")
        active = next(
            (w for w in (wans or []) if w.get("AccessType") == "VDSL" and w.get("Enable")),
            None,
        )
        if active and (active.get("PPPTrigger") != "AlwaysOn" or active.get("IPv6Enable")):
            wd = dict(active)
            wd.pop("Password", None)
            wd["PPPTrigger"] = "AlwaysOn"
            wd["PPPIdletime"] = 0
            wd["IPv6Enable"] = False
            wd["EncodeUsername"] = True
            wd["Username"] = urllib.parse.quote(wd.get("Username", ""), safe="")
            wd["EncodePPPoEServiceName"] = True
            wd["PPPoEServiceName"] = urllib.parse.quote(wd.get("PPPoEServiceName", ""), safe="")
            ml = next((l for l in (links or []) if l.get("ID") == active.get("LowerLayer")), None)
            if ml:
                wd["linkdata"] = ml
            results["wan"] = self.post(
                "ntwk/wan",
                {"csrf": self._csrf(), "action": "update", "data": wd},
                content_type="application/json;charset=UTF-8;enp",
            )

        # 2. LAN DHCPv6 & RADVD off
        d6 = self.get("ntwk/lan_dhcp6s")
        if isinstance(d6, dict) and d6.get("DHCPServerEnable"):
            d6n = dict(d6)
            d6n["DHCPServerEnable"] = False
            results["lan_dhcp6s"] = self.post("ntwk/lan_dhcp6s", {"csrf": self._csrf(), "data": d6n})

        ra = self.get("ntwk/lan_radvd")
        if isinstance(ra, dict) and ra.get("RouterAdvertisementEnable"):
            ran = dict(ra)
            ran["RouterAdvertisementEnable"] = False
            results["lan_radvd"] = self.post("ntwk/lan_radvd", {"csrf": self._csrf(), "data": ran})

        # 3. LAN DNS + 7d lease
        ls = self.get("ntwk/lan_server")
        if isinstance(ls, dict) and (
            ls.get("dnsmode") != "false"
            or ls.get("DNSServerone") != "1.1.1.1"
            or ls.get("DNSServertwo") != "8.8.8.8"
            or int(ls.get("DHCPLeaseTime", 0)) < 604800
        ):
            lsn = dict(ls)
            lsn["dnsmode"] = "false"
            lsn["DNSServerone"] = "1.1.1.1"
            lsn["DNSServertwo"] = "8.8.8.8"
            lsn["DHCPLeaseTime"] = 604800
            results["lan_server"] = self.post("ntwk/lan_server", {"csrf": self._csrf(), "data": lsn})

        # 4. Wi-Fi non-overlapping channel (1/6/11) / 20 MHz / b/g/n (note: g/n disables 802.11n on this firmware)
        wl = self.get("ntwk/WlanBasic")
        if isinstance(wl, list) and wl:
            w0 = wl[0]
            ch = int(w0.get("Channel", 0))
            if (
                ch not in (1, 6, 11)
                or w0.get("X_Wlan11NBWControl") != "20"
                or w0.get("WlanStandard") != "b/g/n"
            ):
                target_ch = ch if ch in (1, 6, 11) else 6
                results["wlan"] = self.update_wifi_radio(channel=target_ch, bandwidth="20", mode="b/g/n", power=100)

        return results

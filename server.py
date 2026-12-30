import json
import mimetypes
import os
import re
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from db import MonitorDB
from diagnostics import run_full_diagnostics
from router_api import DG8045Client

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATA_DIR = os.path.join(BASE_DIR, "data")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
DB_PATH = os.path.join(DATA_DIR, "monitor.db")

MANUAL_COOLDOWN_SEC = 8


def load_config() -> Dict[str, Any]:
    os.makedirs(DATA_DIR, exist_ok=True)
    cfg = {
        "router_url": os.environ.get("ROUTER_URL", "https://192.168.1.1"),
        "username": os.environ.get("ROUTER_USER", "admin"),
        "password": os.environ.get("ROUTER_PASS", ""),
        "poll_interval_sec": 180,
    }
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                for k in ("router_url", "username", "password", "poll_interval_sec"):
                    if k in saved and saved[k] is not None and saved[k] != "":
                        cfg[k] = saved[k]
        except Exception:
            pass
    # Environment variables always take precedence if explicitly set
    if os.environ.get("ROUTER_URL"):
        cfg["router_url"] = os.environ["ROUTER_URL"]
    if os.environ.get("ROUTER_USER"):
        cfg["username"] = os.environ["ROUTER_USER"]
    if os.environ.get("ROUTER_PASS"):
        cfg["password"] = os.environ["ROUTER_PASS"]
    return cfg


def save_config(cfg: Dict[str, Any]):
    os.makedirs(DATA_DIR, exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def parse_cpu_used(cpu_str: str) -> Optional[float]:
    if not cpu_str:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)%\s*idle", cpu_str)
    if m:
        return round(max(0.0, 100.0 - float(m.group(1))), 1)
    return None


def parse_mem_info(mem_str: str) -> Dict[str, Optional[float]]:
    if not mem_str:
        return {"used_kb": None, "free_kb": None, "total_kb": None, "used_pct": None}
    mu = re.search(r"(\d+)K\s*used", mem_str)
    mf = re.search(r"(\d+)K\s*free", mem_str)
    if mu and mf:
        used = int(mu.group(1))
        free = int(mf.group(1))
        total = used + free
        pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
        return {"used_kb": used, "free_kb": free, "total_kb": total, "used_pct": pct}
    return {"used_kb": None, "free_kb": None, "total_kb": None, "used_pct": None}


def parse_logs(log_content: str) -> List[Dict[str, Any]]:
    entries = []
    for raw in (log_content or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("|", 3)
        if len(parts) == 4:
            ts_str, category, severity, msg = parts
        else:
            ts_str, category, severity, msg = "", "System", "Notice", line
        msg_clean = msg.replace("&gt", ">").replace("&lt", "<")
        tag = "system"
        important = False
        if (
            "ERROR_IDLE_DISCONNECT" in msg_clean
            or "DSL connection is" in msg_clean
            or "WAN connection" in msg_clean
            or ts_str.startswith("2010-01-01")
            or "SNTP sync success" in msg_clean
        ):
            tag = "drops"
            important = True
        elif "CWMP" in msg_clean or "ACS" in msg_clean:
            tag = "cwmp"
            important = "modify" in msg_clean.lower() or "failed" in msg_clean.lower()
        elif "Wireless" in msg_clean and ("is connected" in msg_clean or "is disconnected" in msg_clean):
            tag = "devices"
        elif category == "Security" or "Intrusion" in msg_clean or "DROP " in msg_clean:
            tag = "security"
        elif "User admin" in msg_clean:
            tag = "admin"
        entries.append(
            {
                "time": ts_str,
                "category": category,
                "severity": severity,
                "message": msg_clean,
                "tag": tag,
                "important": important,
                "is_reboot_clock": ts_str.startswith("2010-01-01"),
            }
        )
    return entries


def evaluate_drift(raw: Dict[str, Any]) -> List[Dict[str, Any]]:
    checks = []
    wans = raw.get("wan") if isinstance(raw.get("wan"), list) else []
    active_wan = next((w for w in wans if w.get("AccessType") == "VDSL" and w.get("Enable")), None)
    if not active_wan:
        active_wan = next((w for w in wans if w.get("ConnectionStatus") == "Connected"), None)

    lan_server = raw.get("lan_server") if isinstance(raw.get("lan_server"), dict) else {}
    d6 = raw.get("lan_dhcp6s") if isinstance(raw.get("lan_dhcp6s"), dict) else {}
    ra = raw.get("lan_radvd") if isinstance(raw.get("lan_radvd"), dict) else {}
    wlan_list = raw.get("wlan_basic") if isinstance(raw.get("wlan_basic"), list) else []
    w0 = wlan_list[0] if wlan_list else {}
    wps_list = raw.get("wlan_wps") if isinstance(raw.get("wlan_wps"), list) else []
    wps0 = wps_list[0] if wps_list else {}
    fw = raw.get("firewall") if isinstance(raw.get("firewall"), dict) else {}
    dmz = raw.get("dmz") if isinstance(raw.get("dmz"), dict) else {}

    def add(key: str, label: str, expected: str, actual: Any, ok: bool, fixable: bool = True):
        checks.append(
            {
                "key": key,
                "label": label,
                "expected": expected,
                "actual": str(actual) if actual is not None else "Unknown",
                "ok": bool(ok),
                "fixable": fixable,
            }
        )

    if active_wan:
        add(
            "wan_trigger",
            "WAN Dial Trigger",
            "AlwaysOn",
            active_wan.get("PPPTrigger"),
            active_wan.get("PPPTrigger") == "AlwaysOn",
        )
        add(
            "wan_ipv6",
            "WAN IPv6",
            "Disabled",
            "Enabled" if active_wan.get("IPv6Enable") else "Disabled",
            not bool(active_wan.get("IPv6Enable")),
        )

    add(
        "lan_dhcp6",
        "LAN DHCPv6",
        "Disabled",
        "Enabled" if d6.get("DHCPServerEnable") else "Disabled",
        not bool(d6.get("DHCPServerEnable")),
    )
    add(
        "lan_radvd",
        "LAN RADVD / SLAAC",
        "Disabled",
        "Enabled" if ra.get("RouterAdvertisementEnable") else "Disabled",
        not bool(ra.get("RouterAdvertisementEnable")),
    )

    dns_actual = (
        f"{lan_server.get('DNSServerone', '')}, {lan_server.get('DNSServertwo', '')}"
        if str(lan_server.get("dnsmode")) == "false"
        else "Auto (ISP)"
    )
    add(
        "lan_dns",
        "LAN DHCP DNS",
        "1.1.1.1, 8.8.8.8",
        dns_actual,
        str(lan_server.get("dnsmode")) == "false"
        and lan_server.get("DNSServerone") == "1.1.1.1"
        and lan_server.get("DNSServertwo") == "8.8.8.8",
    )

    lease = int(lan_server.get("DHCPLeaseTime") or 0)
    add("dhcp_lease", "DHCP Lease Time", "7 days (604800s)", f"{lease}s", lease >= 604800)

    ch = int(w0.get("Channel") or 0)
    add("wifi_channel", "2.4 GHz Channel", "Fixed (1, 6, or 11)", "Auto" if ch == 0 else f"Ch {ch}", ch in (1, 6, 11))

    bw = w0.get("X_Wlan11NBWControl", "")
    add("wifi_bw", "2.4 GHz Bandwidth", "20 MHz", f"{bw} MHz", bw == "20")

    mode = w0.get("WlanStandard", "")
    add("wifi_mode", "2.4 GHz Mode", "b/g/n", mode, mode == "b/g/n")

    add(
        "wps",
        "WPS Status",
        "Disabled",
        "Enabled" if wps0.get("WpsEnable") else "Disabled",
        not bool(wps0.get("WpsEnable")),
        fixable=False,
    )
    add(
        "firewall",
        "Firewall Protection",
        "Low + Flood Guards",
        f"{fw.get('CurrentLevel', '?')}",
        fw.get("CurrentLevel") in ("Low", "High") and bool(fw.get("SynFlooding")),
        fixable=False,
    )
    add(
        "dmz",
        "DMZ Exposure",
        "Disabled",
        "Enabled" if dmz.get("Enable") else "Disabled",
        not bool(dmz.get("Enable")),
        fixable=False,
    )

    return checks


class MonitorService:
    def __init__(self):
        self.db = MonitorDB(DB_PATH)
        self.cfg = load_config()
        self._router_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._polling_now = False
        self._diag_lock = threading.Lock()
        self._diag_running = False
        self._last_poll_attempt = 0.0
        self._last_error: Optional[str] = None
        self._worker: Optional[threading.Thread] = None

    def start(self):
        self._worker = threading.Thread(target=self._poll_loop, name="router-poller", daemon=True)
        self._worker.start()

    def stop(self):
        self._stop_event.set()

    def _poll_loop(self):
        # Immediate initial poll on startup if password is configured
        if self.cfg.get("password"):
            self.poll_once(trigger="startup", force=True)
        while not self._stop_event.is_set():
            interval = int(self.cfg.get("poll_interval_sec") or 0)
            if interval <= 0:
                self._stop_event.wait(2.0)
                continue
            elapsed = time.time() - self._last_poll_attempt
            wait_sec = max(1.0, min(2.0, interval - elapsed)) if elapsed < interval else 0.0
            if wait_sec > 0:
                self._stop_event.wait(wait_sec)
                continue
            if self.cfg.get("password"):
                self.poll_once(trigger="auto", force=True)
            else:
                self._stop_event.wait(5.0)

    def _with_client(self, fn):
        if not self.cfg.get("password"):
            raise RuntimeError("Router password is not configured. Open Settings to enter credentials.")
        with self._router_lock:
            with DG8045Client(self.cfg["router_url"]) as client:
                client.login(self.cfg["username"], self.cfg["password"])
                return fn(client)

    def poll_once(self, trigger: str = "manual", force: bool = False) -> Tuple[bool, Dict[str, Any]]:
        now = time.time()
        if not force and (now - self._last_poll_attempt) < MANUAL_COOLDOWN_SEC:
            remaining = round(MANUAL_COOLDOWN_SEC - (now - self._last_poll_attempt), 1)
            return False, {"error": f"Please wait {remaining}s before reloading again.", "cooldown_remaining": remaining}

        if not self.cfg.get("password"):
            return False, {"error": "Router credentials not configured. Open Settings to add password."}

        if not self._router_lock.acquire(blocking=False):
            return False, {"error": "A router request is already in progress. Please wait a moment."}

        self._polling_now = True
        self._last_poll_attempt = now
        ts = int(now)
        try:
            prev = self.db.get_last_ok_snapshot()
            with DG8045Client(self.cfg["router_url"]) as client:
                client.login(self.cfg["username"], self.cfg["password"])
                raw = client.fetch_full_snapshot()

            info = raw.get("deviceinfo") if isinstance(raw.get("deviceinfo"), dict) else {}
            diag = raw.get("diagnose_internet") if isinstance(raw.get("diagnose_internet"), dict) else {}
            dev_diag = raw.get("diagnose_device") if isinstance(raw.get("diagnose_device"), dict) else {}
            wan_st = raw.get("wan_st") if isinstance(raw.get("wan_st"), list) else []
            wifi_info = raw.get("wifi_info") if isinstance(raw.get("wifi_info"), list) else []
            hosts = raw.get("hosts") if isinstance(raw.get("hosts"), list) else []

            # Active WAN stats (highest rx+tx or VDSL entry)
            active_st = max(
                wan_st,
                key=lambda x: int(x.get("receivebytes", 0)) + int(x.get("sendbytes", 0)),
                default={},
            )
            rx_bytes = int(active_st.get("receivebytes") or 0)
            tx_bytes = int(active_st.get("sendbytes") or 0)

            rx_mbps = 0.0
            tx_mbps = 0.0
            if prev and prev.get("ts") and ts > prev["ts"]:
                dt = ts - prev["ts"]
                if prev.get("rx_bytes") is not None and rx_bytes >= prev["rx_bytes"]:
                    rx_mbps = round(((rx_bytes - prev["rx_bytes"]) * 8) / (dt * 1_000_000), 2)
                if prev.get("tx_bytes") is not None and tx_bytes >= prev["tx_bytes"]:
                    tx_mbps = round(((tx_bytes - prev["tx_bytes"]) * 8) / (dt * 1_000_000), 2)

            w0_st = wifi_info[0] if wifi_info else {}
            wifi_rx_pkts = int(w0_st.get("receivepacket") or 0)
            wifi_rx_disc = int(w0_st.get("receivediscard") or 0)
            wifi_disc_pct = round((wifi_rx_disc / wifi_rx_pkts) * 100.0, 2) if wifi_rx_pkts > 0 else 0.0

            cpu_pct = parse_cpu_used(dev_diag.get("CPU", ""))
            mem_info = parse_mem_info(dev_diag.get("Mem", ""))

            dev_uptime = int(info.get("UpTime") or 0)
            wan_uptime = int(diag.get("Uptime") or 0)
            wan_status = diag.get("ConnectionStatus") or "Unknown"
            ext_ip = diag.get("ExternalIPAddress") or ""

            drift = evaluate_drift(raw)
            drift_count = sum(1 for c in drift if not c["ok"])

            active_clients = sum(1 for h in hosts if h.get("Active"))

            # Detect watchdog events by comparing with previous successful snapshot
            if prev:
                if prev.get("device_uptime") and dev_uptime < (prev["device_uptime"] - 30):
                    self.db.add_event(
                        "critical",
                        "reboot",
                        "Router rebooted",
                        f"Device uptime reset from {prev['device_uptime']}s to {dev_uptime}s.",
                        ts,
                    )
                elif prev.get("wan_uptime") and wan_uptime < (prev["wan_uptime"] - 30):
                    self.db.add_event(
                        "warning",
                        "wan_drop",
                        "WAN connection dropped & reconnected",
                        f"WAN uptime reset from {prev['wan_uptime']}s to {wan_uptime}s.",
                        ts,
                    )
                if prev.get("external_ip") and ext_ip and ext_ip != prev["external_ip"]:
                    self.db.add_event(
                        "info",
                        "ip_change",
                        "External IP changed",
                        f"{prev['external_ip']} -> {ext_ip}",
                        ts,
                    )
                if prev.get("drift_count") is not None and drift_count > prev["drift_count"]:
                    self.db.add_event(
                        "warning",
                        "drift",
                        "Configuration drift detected",
                        f"{drift_count} setting(s) differ from your stability baseline.",
                        ts,
                    )

            new_devs = self.db.upsert_known_devices(hosts, ts)
            for nd in new_devs:
                self.db.add_event(
                    "info",
                    "new_device",
                    f"New device joined: {nd['name']}",
                    f"MAC {nd['mac']} ({nd['ip']})",
                    ts,
                )

            record = {
                "ts": ts,
                "ok": 1,
                "error": None,
                "device_uptime": dev_uptime,
                "wan_uptime": wan_uptime,
                "wan_status": wan_status,
                "external_ip": ext_ip,
                "down_sync_mbps": float(diag.get("DownMaxBitRate") or 0),
                "up_sync_mbps": float(diag.get("UpMaxBitRate") or 0),
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_mbps": rx_mbps,
                "tx_mbps": tx_mbps,
                "wifi_rx_packets": wifi_rx_pkts,
                "wifi_rx_discards": wifi_rx_disc,
                "wifi_discard_pct": wifi_disc_pct,
                "cpu_used_pct": cpu_pct,
                "mem_used_pct": mem_info["used_pct"],
                "active_clients": active_clients,
                "drift_count": drift_count,
                "raw_json": json.dumps(raw),
            }
            self.db.save_snapshot(record)
            self._last_error = None
            return True, {"ok": True, "ts": ts, "trigger": trigger}
        except Exception as exc:
            err_msg = str(exc)
            self._last_error = err_msg
            self.db.save_snapshot(
                {
                    "ts": ts,
                    "ok": 0,
                    "error": err_msg,
                    "device_uptime": None,
                    "wan_uptime": None,
                    "wan_status": "Unreachable",
                    "external_ip": None,
                    "down_sync_mbps": None,
                    "up_sync_mbps": None,
                    "rx_bytes": None,
                    "tx_bytes": None,
                    "rx_mbps": None,
                    "tx_mbps": None,
                    "wifi_rx_packets": None,
                    "wifi_rx_discards": None,
                    "wifi_discard_pct": None,
                    "cpu_used_pct": None,
                    "mem_used_pct": None,
                    "active_clients": None,
                    "drift_count": None,
                    "raw_json": None,
                }
            )
            return False, {"ok": False, "error": err_msg}
        finally:
            self._polling_now = False
            self._router_lock.release()

    def build_dashboard_state(self, history_hours: int = 24) -> Dict[str, Any]:
        latest = self.db.get_latest_snapshot()
        last_ok = self.db.get_last_ok_snapshot()
        history = self.db.get_history(hours=history_hours)
        events = self.db.get_events(limit=80)
        labels = self.db.get_device_labels()

        raw = json.loads(last_ok["raw_json"]) if (last_ok and last_ok.get("raw_json")) else {}

        info = raw.get("deviceinfo") if isinstance(raw.get("deviceinfo"), dict) else {}
        diag = raw.get("diagnose_internet") if isinstance(raw.get("diagnose_internet"), dict) else {}
        dev_diag = raw.get("diagnose_device") if isinstance(raw.get("diagnose_device"), dict) else {}
        wlan_assoc = raw.get("diagnose_wlan") if isinstance(raw.get("diagnose_wlan"), list) else []
        wlan_basic_list = raw.get("wlan_basic") if isinstance(raw.get("wlan_basic"), list) else []
        w0 = wlan_basic_list[0] if wlan_basic_list else {}
        wlan_live = raw.get("diagnose_wlan_basic") if isinstance(raw.get("diagnose_wlan_basic"), dict) else {}
        hosts = raw.get("hosts") if isinstance(raw.get("hosts"), list) else []
        reservations = raw.get("lan_reservations") if isinstance(raw.get("lan_reservations"), list) else []
        lan_server = raw.get("lan_server") if isinstance(raw.get("lan_server"), dict) else {}
        wifi_info = raw.get("wifi_info") if isinstance(raw.get("wifi_info"), list) else []
        lan_ports = raw.get("diagnose_lan") if isinstance(raw.get("diagnose_lan"), list) else []
        mac_schedules = raw.get("mac_filter") if isinstance(raw.get("mac_filter"), list) else []
        url_filters = raw.get("url_filter") if isinstance(raw.get("url_filter"), list) else []
        sntp = raw.get("sntp") if isinstance(raw.get("sntp"), dict) else {}

        # Wi-Fi MAC filter state
        wf_raw = raw.get("wlan_filter")
        if isinstance(wf_raw, list) and wf_raw:
            wf_raw = wf_raw[0]
        if not isinstance(wf_raw, dict):
            wf_raw = {}
        wf_enabled = bool(wf_raw.get("MACAddressControlEnabled", False))
        wf_policy = int(wf_raw.get("MacFilterPolicy", 0))  # 0=Blocklist, 1=Allowlist
        wf_macs = [
            (m.get("MACAddress") if isinstance(m, dict) else str(m)).upper()
            for m in (wf_raw.get("MACAddresses") or [])
        ]

        # Build lookup maps
        assoc_by_mac = {
            (a.get("AssociatedDeviceMACAddress") or a.get("X_MACAddress") or "").upper(): a
            for a in wlan_assoc
        }
        res_by_mac = {(r.get("Chaddr") or "").upper(): r for r in reservations}
        sched_by_mac: Dict[str, List[str]] = {}
        for rule in mac_schedules:
            rname = rule.get("RuleName") or "Rule"
            for m in (rule.get("Devices") or []):
                mac_k = (m.get("MACAddress") if isinstance(m, dict) else str(m)).upper()
                sched_by_mac.setdefault(mac_k, []).append(rname)

        merged_devices = []
        seen_macs = set()
        for h in hosts:
            mac = (h.get("MACAddress") or "").upper()
            if not mac:
                continue
            seen_macs.add(mac)
            assoc = assoc_by_mac.get(mac, {})
            res_entry = res_by_mac.get(mac)
            is_blocked = wf_enabled and ((wf_policy == 0 and mac in wf_macs) or (wf_policy == 1 and mac not in wf_macs))
            rssi_raw = assoc.get("AssociatedDeviceRssi") or h.get("Rssi")
            try:
                rssi = int(rssi_raw) if rssi_raw not in (None, "") else None
            except ValueError:
                rssi = None

            merged_devices.append(
                {
                    "mac": mac,
                    "hostname": h.get("ActualName") or h.get("HostName") or mac,
                    "label": labels.get(mac) or "",
                    "ip": h.get("IPAddress") or "",
                    "active": bool(h.get("Active")),
                    "interface": h.get("Layer2Interface") or "",
                    "vendor": h.get("VendorClassID") or "",
                    "rssi": rssi,
                    "rate": assoc.get("AssociatedDeviceRate") or h.get("AssociatedDeviceRate") or "",
                    "bandwidth": assoc.get("AssociatedDeviceBandWidth") or "",
                    "stay_time": int(assoc.get("X_StayTime") or 0),
                    "tx_fail_pkt": int(assoc.get("X_TxFailPkt") or 0),
                    "rx_suc_pkt": int(assoc.get("X_RxSucPkt") or 0),
                    "tx_suc_pkt": int(assoc.get("X_TxSucPkt") or 0),
                    "lease_sec": int(h.get("LeaseTime") or 0) if str(h.get("LeaseTime") or "").isdigit() else 0,
                    "reserved": res_entry is not None,
                    "reservation_id": res_entry.get("ID") if res_entry else None,
                    "reserved_ip": res_entry.get("Yiaddr") if res_entry else None,
                    "wifi_blocked": is_blocked,
                    "schedules": sched_by_mac.get(mac, []),
                }
            )

        # Include any blocked MAC not in HostInfo
        for bm in wf_macs:
            if bm not in seen_macs:
                res_entry = res_by_mac.get(bm)
                merged_devices.append(
                    {
                        "mac": bm,
                        "hostname": labels.get(bm) or bm,
                        "label": labels.get(bm) or "",
                        "ip": res_entry.get("Yiaddr") if res_entry else "",
                        "active": False,
                        "interface": "SSID1",
                        "vendor": "",
                        "rssi": None,
                        "rate": "",
                        "bandwidth": "",
                        "stay_time": 0,
                        "tx_fail_pkt": 0,
                        "rx_suc_pkt": 0,
                        "tx_suc_pkt": 0,
                        "lease_sec": 0,
                        "reserved": res_entry is not None,
                        "reservation_id": res_entry.get("ID") if res_entry else None,
                        "reserved_ip": res_entry.get("Yiaddr") if res_entry else None,
                        "wifi_blocked": wf_enabled and wf_policy == 0,
                        "schedules": sched_by_mac.get(bm, []),
                    }
                )

        merged_devices.sort(key=lambda d: (not d["active"], not d["reserved"], d["ip"] or "zzz"))

        # Compute free IPs in DHCP pool
        min_ip = lan_server.get("MinIP") or "192.168.1.2"
        max_ip = lan_server.get("MaxIP") or "192.168.1.65"
        reserved_ips = {r.get("Yiaddr") for r in reservations if r.get("Yiaddr")}

        logs_raw = (raw.get("loginfo") or {}).get("LogContent", "") if isinstance(raw.get("loginfo"), dict) else ""
        parsed_logs = parse_logs(logs_raw)

        mem_info = parse_mem_info(dev_diag.get("Mem", ""))
        cpu_pct = parse_cpu_used(dev_diag.get("CPU", ""))
        drift_checks = evaluate_drift(raw) if raw else []

        w0_st = wifi_info[0] if wifi_info else {}
        rx_pkts = int(w0_st.get("receivepacket") or 0)
        rx_disc = int(w0_st.get("receivediscard") or 0)

        cooldown_left = max(0.0, round(MANUAL_COOLDOWN_SEC - (time.time() - self._last_poll_attempt), 1))

        return {
            "meta": {
                "configured": bool(self.cfg.get("password")),
                "router_url": self.cfg.get("router_url"),
                "username": self.cfg.get("username"),
                "poll_interval_sec": int(self.cfg.get("poll_interval_sec") or 0),
                "polling_now": self._polling_now,
                "diag_running": self._diag_running,
                "cooldown_remaining": cooldown_left,
                "last_sync_ts": last_ok["ts"] if last_ok else None,
                "last_attempt_ok": bool(latest["ok"]) if latest else None,
                "last_error": self._last_error,
                "server_time": int(time.time()),
            },
            "router": {
                "model": info.get("DeviceName") or "DG8045",
                "software_version": info.get("SoftwareVersion") or "",
                "hardware_version": info.get("HardwareVersion") or "",
                "release_date": dev_diag.get("ReleaseDate") or "",
                "mac": dev_diag.get("MacAddress") or "",
                "device_uptime": int(info.get("UpTime") or 0),
                "cpu_used_pct": cpu_pct,
                "mem": mem_info,
                "sntp_time": sntp.get("CurrentLocalTime") or "",
                "sntp_status": sntp.get("Status") or "",
            },
            "wan": {
                "status": diag.get("ConnectionStatus") or (latest["wan_status"] if latest else "Unknown"),
                "link_status": diag.get("LinkStatus") or "",
                "access_type": diag.get("WANAccessType") or "VDSL",
                "uptime": int(diag.get("Uptime") or 0),
                "external_ip": diag.get("ExternalIPAddress") or "",
                "gateway": diag.get("DefaultGateway") or "",
                "dns_servers": diag.get("DNSServers") or "",
                "down_sync_mbps": float(diag.get("DownMaxBitRate") or 0),
                "up_sync_mbps": float(diag.get("UpMaxBitRate") or 0),
                "ipv6_enabled": bool(diag.get("X_IPv6Enable")),
                "ipv6_status": diag.get("X_IPv6ConnectionStatus") or "",
                "rx_bytes": last_ok["rx_bytes"] if last_ok else 0,
                "tx_bytes": last_ok["tx_bytes"] if last_ok else 0,
                "rx_mbps": last_ok["rx_mbps"] if last_ok else 0.0,
                "tx_mbps": last_ok["tx_mbps"] if last_ok else 0.0,
            },
            "wifi": {
                "ssid": w0.get("WifiSsid") or wlan_live.get("SSID") or "",
                "enabled": bool(w0.get("WifiEnable", True)),
                "channel_config": int(w0.get("Channel") or 0),
                "channel_live": int(wlan_live.get("Channel") or w0.get("Channel") or 0),
                "bandwidth": w0.get("X_Wlan11NBWControl") or wlan_live.get("Bandwidth") or "",
                "mode": w0.get("WlanStandard") or wlan_live.get("X_WlanStandard") or "",
                "power": int(w0.get("TransmitPower") or 100),
                "encryption": f"{w0.get('BeaconType', '')} / {w0.get('IEEEiEncryptionMode', '')}",
                "rx_packets": rx_pkts,
                "rx_discards": rx_disc,
                "discard_pct": round((rx_disc / rx_pkts) * 100.0, 2) if rx_pkts > 0 else 0.0,
                "tx_packets": int(w0_st.get("sendpacket") or 0),
                "mac_filter": {
                    "enabled": wf_enabled,
                    "policy": wf_policy,
                    "macs": wf_macs,
                },
            },
            "lan": {
                "min_ip": min_ip,
                "max_ip": max_ip,
                "lease_sec": int(lan_server.get("DHCPLeaseTime") or 0),
                "dns_mode": str(lan_server.get("dnsmode") or ""),
                "dns1": lan_server.get("DNSServerone") or "",
                "dns2": lan_server.get("DNSServertwo") or "",
                "reservations": reservations,
                "reserved_ips": sorted(reserved_ips),
                "ports": [
                    {"name": p.get("Name"), "status": p.get("Status"), "rate": p.get("Rate")}
                    for p in lan_ports
                ],
            },
            "devices": merged_devices,
            "parental": {
                "mac_schedules": mac_schedules,
                "url_filters": url_filters,
            },
            "drift": drift_checks,
            "logs": parsed_logs,
            "history": history,
            "events": events,
            "diagnostics": self.get_last_diagnostics(),
        }

    def get_last_diagnostics(self) -> Optional[Dict[str, Any]]:
        raw = self.db.get_setting("last_diag_json")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def run_diagnostics(self) -> Dict[str, Any]:
        if not self._diag_lock.acquire(blocking=False):
            raise RuntimeError("A health test is already running. Please wait a few seconds.")
        self._diag_running = True
        try:
            host = urlparse(self.cfg.get("router_url", "https://192.168.1.1")).hostname or "192.168.1.1"
            result = run_full_diagnostics(gateway_ip=host)
            self.db.set_setting("last_diag_json", json.dumps(result))
            return result
        finally:
            self._diag_running = False
            self._diag_lock.release()

    # -------------------- Control Actions --------------------

    def run_control(self, action: str, body: Dict[str, Any]) -> Dict[str, Any]:
        def _exec(client: DG8045Client):
            if action == "static_ip_add":
                return client.add_static_ip(body["mac"], body["ip"], body.get("enable", True))
            if action == "static_ip_update":
                return client.update_static_ip(body["id"], body["mac"], body["ip"], body.get("enable", True))
            if action == "static_ip_delete":
                return client.delete_static_ip(body["id"])
            if action == "wifi_block":
                return client.toggle_wifi_block_mac(body["mac"], bool(body["block"]))
            if action == "wifi_filter_mode":
                return client.update_wifi_mac_filter(
                    bool(body["enabled"]), int(body["policy"]), list(body.get("macs") or [])
                )
            if action == "mac_schedule_create":
                return client.create_mac_schedule(
                    body["rule_name"],
                    list(body.get("macs") or []),
                    body.get("daily_from", "00:00"),
                    body.get("daily_to", "23:59"),
                    int(body.get("enable", 1)),
                )
            if action == "mac_schedule_delete":
                return client.delete_mac_schedule(body["id"])
            if action == "url_filter_add":
                return client.add_url_filter(body["url"], body.get("macs"))
            if action == "url_filter_delete":
                return client.delete_url_filter(body["id"])
            if action == "wifi_radio":
                return client.update_wifi_radio(
                    int(body["channel"]), str(body["bandwidth"]), str(body["mode"]), int(body.get("power", 100))
                )
            if action == "repair_drift":
                return client.repair_drift()
            raise ValueError(f"Unknown control action: {action}")

        res = self._with_client(_exec)
        if isinstance(res, dict) and res.get("errcode") not in (None, 0):
            raise RuntimeError(f"Router returned errcode={res.get('errcode')}: {res}")

        self.db.add_event("info", "control", f"Applied control: {action}", json.dumps(body)[:180])
        # Refresh snapshot immediately after a control change
        self.poll_once(trigger=f"control:{action}", force=True)
        return {"ok": True, "result": res}


service = MonitorService()


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "DG8045Monitor/1.0"

    def log_message(self, format: str, *args):
        # Keep terminal output quiet except startup/errors
        pass

    def _send_json(self, payload: Any, status: int = 200):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def _serve_static(self, rel_path: str):
        clean = rel_path.lstrip("/") or "index.html"
        if ".." in clean:
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        full = os.path.normpath(os.path.join(STATIC_DIR, clean))
        if not full.startswith(STATIC_DIR) or not os.path.isfile(full):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        ctype, _ = mimetypes.guess_type(full)
        with open(full, "rb") as f:
            content = f.read()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", (ctype or "application/octet-stream") + ("; charset=utf-8" if ctype and ctype.startswith("text/") or ctype == "application/javascript" else ""))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/state":
            hours = int(qs.get("hours", ["24"])[0])
            hours = max(1, min(336, hours))
            self._send_json(service.build_dashboard_state(history_hours=hours))
            return
        if path == "/api/health":
            self._send_json({"ok": True, "ts": int(time.time())})
            return

        if path == "/":
            self._serve_static("index.html")
        else:
            self._serve_static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()

            if path == "/api/poll":
                ok, res = service.poll_once(trigger="manual", force=False)
                self._send_json(res, status=200 if ok else 429 if "cooldown_remaining" in res else 500)
                return

            if path == "/api/diagnostics/run":
                res = service.run_diagnostics()
                self._send_json({"ok": True, "diagnostics": res})
                return

            if path == "/api/settings":
                if "poll_interval_sec" in body:
                    val = int(body["poll_interval_sec"])
                    if val not in (0, 60, 120, 180, 300, 600):
                        val = max(0, min(3600, val))
                    service.cfg["poll_interval_sec"] = val
                if body.get("router_url"):
                    service.cfg["router_url"] = str(body["router_url"]).strip()
                if body.get("username"):
                    service.cfg["username"] = str(body["username"]).strip()
                if body.get("password"):
                    service.cfg["password"] = str(body["password"])
                save_config(service.cfg)
                if body.get("test_now") and service.cfg.get("password"):
                    ok, poll_res = service.poll_once(trigger="settings", force=True)
                    self._send_json({"ok": ok, "poll": poll_res})
                    return
                self._send_json({"ok": True, "poll_interval_sec": service.cfg["poll_interval_sec"]})
                return

            if path == "/api/controls/device-label":
                service.db.set_device_label(body["mac"], body.get("label", ""))
                self._send_json({"ok": True})
                return

            control_map = {
                "/api/controls/static-ip/add": "static_ip_add",
                "/api/controls/static-ip/update": "static_ip_update",
                "/api/controls/static-ip/delete": "static_ip_delete",
                "/api/controls/wifi-block": "wifi_block",
                "/api/controls/wifi-filter-mode": "wifi_filter_mode",
                "/api/controls/mac-schedule/create": "mac_schedule_create",
                "/api/controls/mac-schedule/delete": "mac_schedule_delete",
                "/api/controls/url-filter/add": "url_filter_add",
                "/api/controls/url-filter/delete": "url_filter_delete",
                "/api/controls/wifi-radio": "wifi_radio",
                "/api/controls/repair-drift": "repair_drift",
            }
            if path in control_map:
                res = service.run_control(control_map[path], body)
                self._send_json(res)
                return

            self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)
        except Exception as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=400)


def main():
    host = "127.0.0.1"
    port = int(os.environ.get("PORT", "8787"))
    service.start()
    httpd = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"DG8045 Router Monitor running at http://{host}:{port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()

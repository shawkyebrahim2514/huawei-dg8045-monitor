import ctypes
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional

CREATION_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _trigger_windows_wifi_scan(wait_sec: float = 1.8) -> bool:
    """Ask Windows WLAN AutoConfig (wlanapi.dll) for a fresh BSSID scan so netsh isn't stale."""
    try:
        wlanapi = ctypes.windll.wlanapi

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", ctypes.c_ulong),
                ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ("InterfaceGuid", GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_uint),
            ]

        class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
            _fields_ = [
                ("dwNumberOfItems", ctypes.c_ulong),
                ("dwIndex", ctypes.c_ulong),
                ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
            ]

        neg_ver = ctypes.c_ulong()
        handle = ctypes.c_void_p()
        if wlanapi.WlanOpenHandle(2, None, ctypes.byref(neg_ver), ctypes.byref(handle)) != 0:
            return False
        try:
            list_ptr = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
            if wlanapi.WlanEnumInterfaces(handle, None, ctypes.byref(list_ptr)) != 0:
                return False
            try:
                count = list_ptr.contents.dwNumberOfItems
                if count > 0:
                    guid = list_ptr.contents.InterfaceInfo[0].InterfaceGuid
                    wlanapi.WlanScan(handle, ctypes.byref(guid), None, None, None)
                    time.sleep(wait_sec)
                    return True
            finally:
                wlanapi.WlanFreeMemory(list_ptr)
        finally:
            wlanapi.WlanCloseHandle(handle, None)
    except Exception:
        return False
    return False


def _run_cmd(cmd: List[str], timeout: int = 15) -> str:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATION_FLAGS,
    )
    return proc.stdout or ""


def run_ping(host: str, count: int = 6) -> Dict[str, Any]:
    out = _run_cmd(["ping", "-n", str(count), "-w", "1500", host], timeout=count * 2 + 6)
    times: List[float] = []
    for m in re.finditer(r"time[=<]\s*(\d+)\s*ms", out, re.IGNORECASE):
        times.append(float(m.group(1)))

    m_loss = re.search(r"Lost\s*=\s*(\d+)\s*\((\d+)%\s*loss\)", out, re.IGNORECASE)
    lost = int(m_loss.group(1)) if m_loss else max(0, count - len(times))
    loss_pct = int(m_loss.group(2)) if m_loss else round((lost / max(1, count)) * 100)

    if times:
        min_ms = min(times)
        max_ms = max(times)
        avg_ms = round(sum(times) / len(times), 1)
        diffs = [abs(times[i] - times[i - 1]) for i in range(1, len(times))]
        jitter_ms = round(sum(diffs) / len(diffs), 1) if diffs else 0.0
    else:
        min_ms = max_ms = avg_ms = jitter_ms = None

    return {
        "host": host,
        "sent": count,
        "received": len(times),
        "lost": lost,
        "loss_pct": loss_pct,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "samples": times,
    }


def check_dns() -> Dict[str, Any]:
    # Discover active Wi-Fi DNS servers from ipconfig /all
    ipcfg = _run_cmd(["ipconfig", "/all"], timeout=8)
    dns_servers: List[str] = []
    in_wifi = False
    reading_dns = False
    for line in ipcfg.splitlines():
        if re.match(r"^\S", line):
            in_wifi = "Wireless LAN adapter Wi-Fi:" in line
            reading_dns = False
            continue
        if not in_wifi:
            continue
        if "DNS Servers" in line:
            reading_dns = True
            m = re.search(r":\s*(\S+)", line)
            if m:
                dns_servers.append(m.group(1))
        elif reading_dns:
            if ":" in line:
                reading_dns = False
            else:
                val = line.strip()
                if val:
                    dns_servers.append(val)

    # Measure real DNS resolution latency on 3 domains
    domains = ["google.com", "cloudflare.com", "github.com"]
    lookups = []
    for dom in domains:
        t0 = time.perf_counter()
        try:
            addrs = socket.getaddrinfo(dom, 443, socket.AF_INET)
            ms = round((time.perf_counter() - t0) * 1000, 1)
            ip = addrs[0][4][0] if addrs else ""
            lookups.append({"domain": dom, "ok": True, "ms": ms, "ip": ip})
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            lookups.append({"domain": dom, "ok": False, "ms": ms, "error": str(exc)})

    ok_ms = [x["ms"] for x in lookups if x["ok"]]
    avg_ms = round(sum(ok_ms) / len(ok_ms), 1) if ok_ms else None
    using_custom_dns = any(d in ("1.1.1.1", "8.8.8.8", "1.0.0.1", "8.8.4.4") for d in dns_servers)

    return {
        "active_servers": dns_servers,
        "using_custom_dns": using_custom_dns,
        "avg_ms": avg_ms,
        "lookups": lookups,
    }


def check_wifi_interface() -> Dict[str, Any]:
    out = _run_cmd(["netsh", "wlan", "show", "interfaces"], timeout=8)
    fields: Dict[str, str] = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip().lower()] = v.strip()

    def _to_int(val: Optional[str]) -> Optional[int]:
        if not val:
            return None
        m = re.search(r"-?\d+", val)
        return int(m.group(0)) if m else None

    return {
        "state": fields.get("state", "unknown"),
        "ssid": fields.get("ssid", ""),
        "bssid": fields.get("ap bssid", fields.get("bssid", "")).lower(),
        "band": fields.get("band", ""),
        "channel": _to_int(fields.get("channel")),
        "radio_type": fields.get("radio type", ""),
        "rx_mbps": _to_int(fields.get("receive rate (mbps)")),
        "tx_mbps": _to_int(fields.get("transmit rate (mbps)")),
        "signal_pct": _to_int(fields.get("signal")),
        "rssi": _to_int(fields.get("rssi")),
        "adapter": fields.get("description", ""),
    }


def scan_neighbor_channels(own_bssid: str = "", own_ssid: str = "", current_channel: Optional[int] = None) -> Dict[str, Any]:
    _trigger_windows_wifi_scan(wait_sec=2.0)
    out = _run_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
    networks: List[Dict[str, Any]] = []
    cur_ssid = ""
    cur_bssid: Optional[Dict[str, Any]] = None

    def flush():
        nonlocal cur_bssid
        if cur_bssid and cur_bssid.get("channel") is not None:
            networks.append(cur_bssid)
        cur_bssid = None

    for raw in out.splitlines():
        line = raw.strip()
        m_ssid = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if m_ssid:
            flush()
            cur_ssid = m_ssid.group(1).strip() or "(Hidden)"
            continue
        m_bssid = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:]+)$", line)
        if m_bssid:
            flush()
            b = m_bssid.group(1).lower()
            cur_bssid = {
                "ssid": cur_ssid,
                "bssid": b,
                "signal_pct": 0,
                "radio_type": "",
                "band": "",
                "channel": None,
                "utilization_pct": None,
                "is_own": (own_bssid and b == own_bssid.lower()) or (own_ssid and cur_ssid == own_ssid),
            }
            continue
        if not cur_bssid:
            continue
        if line.startswith("Signal"):
            m = re.search(r"(\d+)\s*%", line)
            if m:
                cur_bssid["signal_pct"] = int(m.group(1))
        elif line.startswith("Radio type"):
            cur_bssid["radio_type"] = line.split(":", 1)[1].strip()
        elif line.startswith("Band"):
            cur_bssid["band"] = line.split(":", 1)[1].strip()
        elif line.startswith("Channel") and "Utilization" not in line:
            m = re.search(r"(\d+)", line)
            if m:
                cur_bssid["channel"] = int(m.group(1))
        elif "Channel Utilization" in line:
            m = re.search(r"\((\d+)\s*%\)", line)
            if m:
                cur_bssid["utilization_pct"] = int(m.group(1))
    flush()

    neighbors_24 = [
        n for n in networks
        if not n["is_own"] and (n["band"] == "2.4 GHz" or (n["channel"] is not None and 1 <= n["channel"] <= 14))
    ]
    neighbors_24.sort(key=lambda x: x["signal_pct"], reverse=True)

    # Score the 3 non-overlapping 2.4 GHz channels (1, 6, 11)
    # Co-channel (dist=0) weighs 1.0x, overlapping neighbors (dist=1..4) weigh (5-dist)/5 * 0.7x
    channel_scores: List[Dict[str, Any]] = []
    for ch in (1, 6, 11):
        score = 0.0
        direct = []
        overlapping = []
        for n in neighbors_24:
            nc = n["channel"]
            if nc is None:
                continue
            dist = abs(nc - ch)
            if dist == 0:
                direct.append(n)
                util_bonus = (n["utilization_pct"] or 0) * 0.8
                score += max(10, n["signal_pct"]) + util_bonus
            elif dist <= 4:
                overlapping.append(n)
                weight = ((5 - dist) / 5.0) * 0.75
                score += max(8, n["signal_pct"]) * weight

        loudest = max(direct, key=lambda x: x["signal_pct"], default=None)
        channel_scores.append(
            {
                "channel": ch,
                "score": round(score, 1),
                "direct_count": len(direct),
                "overlap_count": len(overlapping),
                "loudest_ssid": loudest["ssid"] if loudest else None,
                "loudest_signal": loudest["signal_pct"] if loudest else 0,
            }
        )

    best_ch = (
        min(
            channel_scores,
            key=lambda c: (c["score"], 0 if c["channel"] == current_channel else 1),
        )["channel"]
        if channel_scores
        else (current_channel or 6)
    )
    max_score = max([c["score"] for c in channel_scores] + [100.0])
    for c in channel_scores:
        c["recommended"] = c["channel"] == best_ch
        c["congestion_pct"] = min(100, round((c["score"] / max_score) * 100)) if max_score > 0 else 0

    return {
        "total_24ghz_neighbors": len(neighbors_24),
        "best_channel": best_ch,
        "channels": channel_scores,
        "neighbors": neighbors_24[:25],
    }


def run_full_diagnostics(gateway_ip: str = "192.168.1.1") -> Dict[str, Any]:
    ts = int(time.time())
    wifi = check_wifi_interface()
    router_ping = run_ping(gateway_ip, count=6)
    inet_ping = run_ping("1.1.1.1", count=6)
    dns = check_dns()
    scan = scan_neighbor_channels(
        own_bssid=wifi.get("bssid", ""),
        own_ssid=wifi.get("ssid", ""),
        current_channel=wifi.get("channel"),
    )

    findings: List[Dict[str, str]] = []
    grade = "healthy"

    def bump(level: str):
        nonlocal grade
        order = {"healthy": 0, "warning": 1, "critical": 2}
        if order[level] > order[grade]:
            grade = level

    # 1. Wi-Fi radio mode check (catch DG8045 g/n bug!)
    rtype = wifi.get("radio_type", "")
    if "802.11g" in rtype or "802.11b" in rtype:
        bump("critical")
        findings.append({
            "severity": "critical",
            "text": f"Wi-Fi fell back to legacy {rtype} ({wifi.get('rx_mbps')} Mbps). Set router Wi-Fi mode to b/g/n to restore 802.11n!",
        })
    elif rtype:
        findings.append({
            "severity": "ok",
            "text": f"Wi-Fi link is healthy: {rtype} on Ch {wifi.get('channel')} ({wifi.get('rx_mbps')} ↓ / {wifi.get('tx_mbps')} ↑ Mbps, RSSI {wifi.get('rssi')} dBm).",
        })

    # 2. Router ping check
    if router_ping["loss_pct"] > 0 or (router_ping["avg_ms"] is not None and router_ping["avg_ms"] > 25):
        bump("critical")
        findings.append({
            "severity": "critical",
            "text": f"Local Wi-Fi latency to router is high ({router_ping['avg_ms']} ms avg, {router_ping['loss_pct']}% loss). Check channel interference or heavy local Wi-Fi traffic.",
        })
    elif router_ping["avg_ms"] is not None and router_ping["avg_ms"] > 8:
        bump("warning")
        findings.append({
            "severity": "warning",
            "text": f"Local Wi-Fi ping is slightly elevated ({router_ping['avg_ms']} ms avg, max {router_ping['max_ms']} ms).",
        })
    elif router_ping["avg_ms"] is not None:
        findings.append({
            "severity": "ok",
            "text": f"Local Wi-Fi latency to router is crisp ({router_ping['avg_ms']} ms avg, {router_ping['jitter_ms']} ms jitter, 0% loss).",
        })

    # 3. Internet ping check
    if inet_ping["loss_pct"] > 0 or (inet_ping["avg_ms"] is not None and inet_ping["avg_ms"] > 120):
        bump("critical")
        findings.append({
            "severity": "critical",
            "text": f"Internet latency/loss degraded ({inet_ping['avg_ms']} ms avg, {inet_ping['loss_pct']}% loss). Possible ISP congestion or upload saturation.",
        })
    elif inet_ping["avg_ms"] is not None and inet_ping["avg_ms"] > 75:
        bump("warning")
        findings.append({
            "severity": "warning",
            "text": f"Internet ping is moderately elevated ({inet_ping['avg_ms']} ms avg, max {inet_ping['max_ms']} ms).",
        })
    elif inet_ping["avg_ms"] is not None:
        findings.append({
            "severity": "ok",
            "text": f"Internet ping to 1.1.1.1 is solid ({inet_ping['avg_ms']} ms avg, {inet_ping['jitter_ms']} ms jitter, 0% loss).",
        })

    # 4. DNS pickup check
    if not dns["using_custom_dns"] and dns["active_servers"]:
        bump("warning")
        findings.append({
            "severity": "warning",
            "text": f"This PC is still using {', '.join(dns['active_servers'])} for DNS. Toggle Wi-Fi off/on once to pick up 1.1.1.1 / 8.8.8.8.",
        })
    elif dns["using_custom_dns"]:
        findings.append({
            "severity": "ok",
            "text": f"Active PC DNS is using {', '.join(dns['active_servers'])} (avg lookup {dns['avg_ms']} ms).",
        })

    # 5. Channel congestion check
    cur_ch = wifi.get("channel")
    best_ch = scan.get("best_channel")
    if cur_ch and best_ch and cur_ch != best_ch:
        cur_score = next((c["score"] for c in scan["channels"] if c["channel"] == cur_ch), None)
        best_score = next((c["score"] for c in scan["channels"] if c["channel"] == best_ch), 0)
        if cur_score is None or cur_score > best_score * 1.25:
            bump("warning")
            findings.append({
                "severity": "warning",
                "text": f"Channel {best_ch} looks cleaner right now than your current Channel {cur_ch} ({scan['total_24ghz_neighbors']} nearby 2.4 GHz APs).",
            })
        else:
            findings.append({
                "severity": "ok",
                "text": f"Current Channel {cur_ch} is comparable to the cleanest channel (Ch {best_ch}).",
            })
    elif cur_ch and best_ch == cur_ch:
        findings.append({
            "severity": "ok",
            "text": f"You are already on the cleanest non-overlapping 2.4 GHz channel (Channel {cur_ch}).",
        })

    return {
        "ts": ts,
        "grade": grade,
        "findings": findings,
        "router_ping": router_ping,
        "internet_ping": inet_ping,
        "dns": dns,
        "wifi_link": wifi,
        "channel_scan": scan,
    }

import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional


class MonitorDB:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self):
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    ok INTEGER NOT NULL,
                    error TEXT,
                    device_uptime INTEGER,
                    wan_uptime INTEGER,
                    wan_status TEXT,
                    external_ip TEXT,
                    down_sync_mbps REAL,
                    up_sync_mbps REAL,
                    rx_bytes INTEGER,
                    tx_bytes INTEGER,
                    rx_mbps REAL,
                    tx_mbps REAL,
                    wifi_rx_packets INTEGER,
                    wifi_rx_discards INTEGER,
                    wifi_discard_pct REAL,
                    cpu_used_pct REAL,
                    mem_used_pct REAL,
                    active_clients INTEGER,
                    drift_count INTEGER,
                    raw_json TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON snapshots(ts);

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

                CREATE TABLE IF NOT EXISTS known_devices (
                    mac TEXT PRIMARY KEY,
                    first_seen INTEGER NOT NULL,
                    last_seen INTEGER NOT NULL,
                    last_name TEXT,
                    last_ip TEXT,
                    custom_label TEXT
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )

    def get_setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str):
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, str(value)),
            )

    def add_event(self, severity: str, kind: str, title: str, detail: str = "", ts: Optional[int] = None):
        ts = ts or int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO events(ts, severity, kind, title, detail) VALUES(?, ?, ?, ?, ?)",
                (ts, severity, kind, title, detail),
            )

    def get_latest_snapshot(self) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
            return dict(row) if row else None

    def get_last_ok_snapshot(self) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM snapshots WHERE ok = 1 ORDER BY id DESC LIMIT 1").fetchone()
            return dict(row) if row else None

    def save_snapshot(self, record: Dict[str, Any]):
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO snapshots (
                    ts, ok, error, device_uptime, wan_uptime, wan_status, external_ip,
                    down_sync_mbps, up_sync_mbps, rx_bytes, tx_bytes, rx_mbps, tx_mbps,
                    wifi_rx_packets, wifi_rx_discards, wifi_discard_pct,
                    cpu_used_pct, mem_used_pct, active_clients, drift_count, raw_json
                ) VALUES (
                    :ts, :ok, :error, :device_uptime, :wan_uptime, :wan_status, :external_ip,
                    :down_sync_mbps, :up_sync_mbps, :rx_bytes, :tx_bytes, :rx_mbps, :tx_mbps,
                    :wifi_rx_packets, :wifi_rx_discards, :wifi_discard_pct,
                    :cpu_used_pct, :mem_used_pct, :active_clients, :drift_count, :raw_json
                )
                """,
                record,
            )
            # Prune snapshots older than 14 days to keep SQLite compact
            cutoff = int(time.time()) - 14 * 86400
            conn.execute("DELETE FROM snapshots WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))

    def get_history(self, hours: int = 24, limit: int = 360) -> List[Dict[str, Any]]:
        since = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ts, ok, error, device_uptime, wan_uptime, wan_status, external_ip,
                       rx_mbps, tx_mbps, wifi_discard_pct, cpu_used_pct, mem_used_pct,
                       active_clients, drift_count
                FROM snapshots
                WHERE ts >= ?
                ORDER BY ts ASC
                LIMIT ?
                """,
                (since, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_events(self, limit: int = 80) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, severity, kind, title, detail FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_known_devices(self, hosts: List[Dict[str, Any]], ts: int) -> List[Dict[str, Any]]:
        new_devices = []
        with self._lock, self._connect() as conn:
            existing_rows = conn.execute("SELECT mac, custom_label FROM known_devices").fetchall()
            existing = {r["mac"]: r["custom_label"] for r in existing_rows}
            had_any = len(existing) > 0
            for h in hosts:
                mac = (h.get("MACAddress") or "").strip().upper()
                if not mac:
                    continue
                name = h.get("ActualName") or h.get("HostName") or mac
                ip = h.get("IPAddress") or ""
                if mac not in existing:
                    conn.execute(
                        "INSERT INTO known_devices(mac, first_seen, last_seen, last_name, last_ip, custom_label) "
                        "VALUES(?, ?, ?, ?, ?, NULL)",
                        (mac, ts, ts, name, ip),
                    )
                    if had_any:
                        new_devices.append({"mac": mac, "name": name, "ip": ip})
                else:
                    conn.execute(
                        "UPDATE known_devices SET last_seen = ?, last_name = ?, last_ip = ? WHERE mac = ?",
                        (ts, name, ip, mac),
                    )
        return new_devices

    def get_device_labels(self) -> Dict[str, str]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT mac, custom_label FROM known_devices WHERE custom_label IS NOT NULL AND custom_label != ''"
            ).fetchall()
            return {r["mac"]: r["custom_label"] for r in rows}

    def set_device_label(self, mac: str, label: str):
        mac = mac.strip().upper()
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO known_devices(mac, first_seen, last_seen, last_name, last_ip, custom_label)
                VALUES(?, ?, ?, ?, '', ?)
                ON CONFLICT(mac) DO UPDATE SET custom_label = excluded.custom_label
                """,
                (mac, now, now, label or mac, label.strip()),
            )

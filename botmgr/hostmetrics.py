"""Host load metrics for the server status page.

Samples /proc counters every few seconds, keeps raw samples for 48
hours and 1-minute averages for 31 days in the manager's existing
SQLite database. Standard library only: the numbers come straight
from /proc/stat, /proc/meminfo, /proc/diskstats and /proc/net/dev.
"""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

RAW_RETENTION_S = 48 * 3600
ROLLUP_RETENTION_S = 31 * 86400
SECTOR_BYTES = 512

_WHOLE_DISK = re.compile(r"^(?:[sh]d[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS host_metrics (
    ts REAL PRIMARY KEY,
    cpu REAL NOT NULL,
    mem REAL NOT NULL,
    mem_used INTEGER NOT NULL,
    mem_total INTEGER NOT NULL,
    disk_read REAL NOT NULL,
    disk_write REAL NOT NULL,
    net_rx REAL NOT NULL,
    net_tx REAL NOT NULL,
    load1 REAL NOT NULL,
    disk_used INTEGER NOT NULL,
    disk_total INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS host_metrics_1min (
    ts REAL PRIMARY KEY,
    cpu REAL NOT NULL,
    mem REAL NOT NULL,
    mem_used INTEGER NOT NULL,
    mem_total INTEGER NOT NULL,
    disk_read REAL NOT NULL,
    disk_write REAL NOT NULL,
    net_rx REAL NOT NULL,
    net_tx REAL NOT NULL,
    load1 REAL NOT NULL,
    disk_used INTEGER NOT NULL,
    disk_total INTEGER NOT NULL
);
"""

_COLUMNS = (
    "ts, cpu, mem, mem_used, mem_total, disk_read, disk_write,"
    " net_rx, net_tx, load1, disk_used, disk_total"
)

RANGES: dict[str, tuple[int, int]] = {
    # range key -> (window seconds, bucket seconds; 0 = raw samples)
    # The 1-hour graph averages the raw 5-second samples into
    # 30-second buckets: disk and network rates are bursty at 5
    # seconds and draw as noise otherwise. Buckets below a minute
    # aggregate the raw table, longer ones the 1-minute rollup.
    "1h": (3600, 30),
    "24h": (86400, 60),
    "7d": (7 * 86400, 600),
    "30d": (30 * 86400, 3600),
}


def parse_cpu_times(text: str) -> tuple[int, int]:
    """(idle, total) jiffies from the aggregate line of /proc/stat."""
    for line in text.splitlines():
        if line.startswith("cpu "):
            fields = [int(v) for v in line.split()[1:]]
            idle = fields[3] + fields[4]
            return idle, sum(fields)
    raise ValueError("no aggregate cpu line")


def cpu_percent(prev: tuple[int, int], cur: tuple[int, int]) -> float:
    idle_delta = cur[0] - prev[0]
    total_delta = cur[1] - prev[1]
    if total_delta <= 0:
        return 0.0
    return round(100.0 * (1.0 - idle_delta / total_delta), 1)


def parse_meminfo(text: str) -> tuple[int, int]:
    """(used, total) bytes from /proc/meminfo; used = total - available."""
    values: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("MemTotal:", "MemAvailable:"):
            values[parts[0]] = int(parts[1]) * 1024
    total = values["MemTotal:"]
    return total - values["MemAvailable:"], total


def parse_disk_counters(text: str) -> tuple[int, int]:
    """(read, written) bytes summed over whole-disk devices."""
    read_sectors = 0
    written_sectors = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14 or not _WHOLE_DISK.match(parts[2]):
            continue
        read_sectors += int(parts[5])
        written_sectors += int(parts[9])
    return read_sectors * SECTOR_BYTES, written_sectors * SECTOR_BYTES


def parse_net_counters(text: str) -> tuple[int, int]:
    """(received, transmitted) bytes summed over non-loopback devices."""
    rx = 0
    tx = 0
    for line in text.splitlines():
        if ":" not in line:
            continue
        iface, _, rest = line.partition(":")
        if iface.strip() == "lo":
            continue
        fields = rest.split()
        if len(fields) < 16:
            continue
        rx += int(fields[0])
        tx += int(fields[8])
    return rx, tx


def parse_loadavg(text: str) -> float:
    return float(text.split()[0])


class HostSampler:
    """Reads /proc and turns counters into per-second rates."""

    def __init__(self, fs_path: Path, proc_root: Path = Path("/proc")) -> None:
        self._proc = proc_root
        self._fs_path = fs_path
        self._prev_cpu: tuple[int, int] | None = None
        self._prev_disk: tuple[int, int] | None = None
        self._prev_net: tuple[int, int] | None = None
        self._prev_ts: float | None = None

    def _read(self, name: str) -> str:
        return (self._proc / name).read_text(encoding="ascii", errors="replace")

    def sample(self, now: float) -> dict[str, Any]:
        cpu = parse_cpu_times(self._read("stat"))
        disk = parse_disk_counters(self._read("diskstats"))
        net = parse_net_counters(self._read("net/dev"))
        mem_used, mem_total = parse_meminfo(self._read("meminfo"))
        load1 = parse_loadavg(self._read("loadavg"))
        uptime_s = float(self._read("uptime").split()[0])
        vfs = os.statvfs(self._fs_path)
        disk_total = vfs.f_blocks * vfs.f_frsize
        disk_used = disk_total - vfs.f_bfree * vfs.f_frsize

        cpu_pct = 0.0
        disk_read = disk_write = net_rx = net_tx = 0.0
        if self._prev_ts is not None and now > self._prev_ts:
            dt = now - self._prev_ts
            cpu_pct = cpu_percent(self._prev_cpu or (0, 0), cpu)
            if self._prev_disk is not None:
                disk_read = max(0.0, (disk[0] - self._prev_disk[0]) / dt)
                disk_write = max(0.0, (disk[1] - self._prev_disk[1]) / dt)
            if self._prev_net is not None:
                net_rx = max(0.0, (net[0] - self._prev_net[0]) / dt)
                net_tx = max(0.0, (net[1] - self._prev_net[1]) / dt)
        self._prev_cpu = cpu
        self._prev_disk = disk
        self._prev_net = net
        self._prev_ts = now
        return {
            "ts": now,
            "cpu": cpu_pct,
            "mem": round(100.0 * mem_used / mem_total, 1) if mem_total else 0.0,
            "mem_used": mem_used,
            "mem_total": mem_total,
            "disk_read": round(disk_read, 1),
            "disk_write": round(disk_write, 1),
            "net_rx": round(net_rx, 1),
            "net_tx": round(net_tx, 1),
            "load1": load1,
            "uptime_s": uptime_s,
            "disk_used": disk_used,
            "disk_total": disk_total,
        }


class HostMetrics:
    """Sampler plus tiered storage in the manager's SQLite database."""

    def __init__(self, db_path: Path, fs_path: Path) -> None:
        self._sampler = HostSampler(fs_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._last_rollup_minute: int | None = None
        self._latest: dict[str, Any] | None = None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def sample_and_store(self, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else now
        sample = self._sampler.sample(ts)
        self._latest = sample
        with self._lock:
            self._conn.execute(
                f"INSERT OR REPLACE INTO host_metrics ({_COLUMNS})"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    sample["ts"],
                    sample["cpu"],
                    sample["mem"],
                    sample["mem_used"],
                    sample["mem_total"],
                    sample["disk_read"],
                    sample["disk_write"],
                    sample["net_rx"],
                    sample["net_tx"],
                    sample["load1"],
                    sample["disk_used"],
                    sample["disk_total"],
                ),
            )
            self._conn.commit()
            minute = int(ts // 60)
            if self._last_rollup_minute != minute:
                self._last_rollup_minute = minute
                self._rollup_and_prune(ts)
        return sample

    def _rollup_and_prune(self, now: float) -> None:
        current_minute = int(now // 60) * 60
        self._conn.execute(
            "INSERT OR REPLACE INTO host_metrics_1min"
            f" ({_COLUMNS})"
            " SELECT CAST(ts / 60 AS INTEGER) * 60, AVG(cpu), AVG(mem),"
            " CAST(AVG(mem_used) AS INTEGER), CAST(AVG(mem_total) AS INTEGER),"
            " AVG(disk_read), AVG(disk_write), AVG(net_rx), AVG(net_tx),"
            " AVG(load1), CAST(AVG(disk_used) AS INTEGER),"
            " CAST(AVG(disk_total) AS INTEGER)"
            " FROM host_metrics WHERE ts < ? GROUP BY 1",
            (current_minute,),
        )
        self._conn.execute(
            "DELETE FROM host_metrics WHERE ts < ?", (now - RAW_RETENTION_S,)
        )
        self._conn.execute(
            "DELETE FROM host_metrics_1min WHERE ts < ?",
            (now - ROLLUP_RETENTION_S,),
        )
        self._conn.commit()

    def current(self) -> dict[str, Any] | None:
        if self._latest is not None:
            return dict(self._latest)
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_COLUMNS} FROM host_metrics ORDER BY ts DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        sample = dict(zip([c.split()[0] for c in _COLUMNS.split(", ")], row))
        sample["uptime_s"] = None
        return sample

    def history(self, range_key: str, now: float | None = None) -> dict[str, Any]:
        ts_now = time.time() if now is None else now
        window, bucket = RANGES[range_key]
        since = ts_now - window
        with self._lock:
            if bucket == 0:
                rows = self._conn.execute(
                    f"SELECT {_COLUMNS} FROM host_metrics"
                    " WHERE ts >= ? ORDER BY ts",
                    (since,),
                ).fetchall()
            else:
                table = "host_metrics" if bucket < 60 else "host_metrics_1min"
                rows = self._conn.execute(
                    " SELECT CAST(ts / ? AS INTEGER) * ?, AVG(cpu), AVG(mem),"
                    " CAST(AVG(mem_used) AS INTEGER),"
                    " CAST(AVG(mem_total) AS INTEGER), AVG(disk_read),"
                    " AVG(disk_write), AVG(net_rx), AVG(net_tx), AVG(load1),"
                    " CAST(AVG(disk_used) AS INTEGER),"
                    " CAST(AVG(disk_total) AS INTEGER)"
                    f" FROM {table} WHERE ts >= ? GROUP BY 1"
                    " ORDER BY 1",
                    (bucket, bucket, since - bucket),
                ).fetchall()
        keys = [c.split()[0] for c in _COLUMNS.split(", ")]
        series: dict[str, list[Any]] = {k: [] for k in keys}
        if bucket == 0:
            for row in rows:
                for key, value in zip(keys, row):
                    series[key].append(value)
            return series
        # Emit the full bucket grid for the window, with None where
        # no sample exists. A series that only spans the buckets
        # holding data would stretch that data across the whole
        # chart and draw lines across outages; nulls leave the
        # missing stretches unplotted instead.
        by_ts = {float(row[0]): row for row in rows}
        start = int(since // bucket) * bucket
        end = int(ts_now // bucket) * bucket
        grid_ts = start
        while grid_ts <= end:
            series["ts"].append(float(grid_ts))
            row = by_ts.get(float(grid_ts))
            for idx, key in enumerate(keys[1:], start=1):
                series[key].append(row[idx] if row is not None else None)
            grid_ts += bucket
        return series

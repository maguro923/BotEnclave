from __future__ import annotations

from pathlib import Path

import pytest

from botmgr.hostmetrics import (
    HostMetrics,
    HostSampler,
    cpu_percent,
    parse_cpu_times,
    parse_disk_counters,
    parse_meminfo,
    parse_net_counters,
)

STAT = """\
cpu  100 0 100 700 100 0 0 0 0 0
cpu0 50 0 50 350 50 0 0 0 0 0
intr 0
"""

MEMINFO = """\
MemTotal:        8000000 kB
MemFree:         1000000 kB
MemAvailable:    3000000 kB
Buffers:          100000 kB
"""

DISKSTATS = """\
   8       0 sda 100 0 2000 0 50 0 1000 0 0 0 0 0 0 0 0
   8       1 sda1 10 0 200 0 5 0 100 0 0 0 0 0 0 0 0
 259       0 nvme0n1 200 0 4000 0 80 0 1600 0 0 0 0 0 0 0 0
 259       1 nvme0n1p1 20 0 400 0 8 0 160 0 0 0 0 0 0 0 0
   7       0 loop0 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0
"""

NETDEV = """\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 5000      50    0    0    0     0          0         0     5000      50    0    0    0     0       0          0
  eth0: 100000    900    0    0    0     0          0         0    40000     500    0    0    0     0       0          0
"""


def test_parse_cpu_times_uses_aggregate_line() -> None:
    idle, total = parse_cpu_times(STAT)
    assert idle == 800
    assert total == 1000


def test_cpu_percent_from_deltas() -> None:
    assert cpu_percent((800, 1000), (900, 1200)) == 50.0
    assert cpu_percent((800, 1000), (800, 1000)) == 0.0


def test_parse_meminfo_used_is_total_minus_available() -> None:
    used, total = parse_meminfo(MEMINFO)
    assert total == 8000000 * 1024
    assert used == 5000000 * 1024


def test_parse_disk_counters_skips_partitions_and_loops() -> None:
    read, written = parse_disk_counters(DISKSTATS)
    assert read == (2000 + 4000) * 512
    assert written == (1000 + 1600) * 512


def test_parse_net_counters_skips_loopback() -> None:
    rx, tx = parse_net_counters(NETDEV)
    assert rx == 100000
    assert tx == 40000


def _proc_tree(tmp_path: Path, *, cpu_idle: int) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "net").mkdir()
    (proc / "stat").write_text(
        f"cpu  100 0 100 {cpu_idle} 100 0 0 0 0 0\n", encoding="ascii"
    )
    (proc / "meminfo").write_text(MEMINFO, encoding="ascii")
    (proc / "diskstats").write_text(DISKSTATS, encoding="ascii")
    (proc / "net" / "dev").write_text(NETDEV, encoding="ascii")
    (proc / "loadavg").write_text("0.50 0.40 0.30 1/100 123\n", encoding="ascii")
    (proc / "uptime").write_text("3600.00 3000.00\n", encoding="ascii")
    return proc


def test_sampler_first_sample_has_zero_rates(tmp_path: Path) -> None:
    sampler = HostSampler(tmp_path, proc_root=_proc_tree(tmp_path, cpu_idle=700))
    sample = sampler.sample(1000.0)
    assert sample["cpu"] == 0.0
    assert sample["disk_read"] == 0.0
    assert sample["mem"] == 62.5
    assert sample["load1"] == 0.5
    assert sample["uptime_s"] == 3600.0
    assert sample["disk_total"] > 0


def test_sampler_second_sample_computes_rates(tmp_path: Path) -> None:
    proc = _proc_tree(tmp_path, cpu_idle=700)
    sampler = HostSampler(tmp_path, proc_root=proc)
    sampler.sample(1000.0)
    (proc / "stat").write_text("cpu  150 0 150 800 100 0 0 0 0 0\n", encoding="ascii")
    sample = sampler.sample(1005.0)
    # idle +100 of total +200 over the interval -> 50% busy
    assert sample["cpu"] == 50.0


def _metrics(tmp_path: Path) -> HostMetrics:
    proc = _proc_tree(tmp_path, cpu_idle=700)
    metrics = HostMetrics(tmp_path / "metrics.db", tmp_path)
    metrics._sampler = HostSampler(tmp_path, proc_root=proc)
    return metrics


def test_store_current_and_raw_history(tmp_path: Path) -> None:
    metrics = _metrics(tmp_path)
    metrics.sample_and_store(now=1000.0)
    metrics.sample_and_store(now=1035.0)
    current = metrics.current()
    assert current is not None
    assert current["ts"] == 1035.0
    series = metrics.history("1h", now=1035.0)
    # The 1-hour history averages raw samples into 30-second
    # buckets and returns the full window grid: buckets without
    # data are None so the chart leaves them unplotted.
    assert len(series["ts"]) == 121
    points = [(t, v) for t, v in zip(series["ts"], series["cpu"]) if v is not None]
    assert [t for t, _v in points] == [990.0, 1020.0]
    metrics.close()


def test_history_1h_averages_into_30s_buckets(tmp_path: Path) -> None:
    metrics = _metrics(tmp_path)
    base = 30 * 100000  # a 30-second boundary
    for i in range(6):
        metrics._conn.execute(
            "INSERT INTO host_metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (base + i * 5, float(i * 10), 0.0, 0, 1, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 1),
        )
    metrics._conn.commit()
    series = metrics.history("1h", now=base + 25)
    points = [(t, v) for t, v in zip(series["ts"], series["cpu"]) if v is not None]
    assert points == [(float(base), 25.0)]
    metrics.close()


def test_history_without_data_returns_null_grid(tmp_path: Path) -> None:
    metrics = _metrics(tmp_path)
    now = 3600.0 * 100000  # an hour boundary
    series = metrics.history("30d", now=now)
    assert len(series["ts"]) == 721
    assert series["ts"][0] == now - 30 * 86400
    assert series["ts"][-1] == now
    assert all(v is None for v in series["cpu"])
    assert all(v is None for v in series["net_rx"])
    metrics.close()


def test_rollup_and_prune(tmp_path: Path) -> None:
    metrics = _metrics(tmp_path)
    base = 60 * 100000  # a minute boundary
    for i in range(6):
        metrics.sample_and_store(now=base + i * 5)
    # Next minute triggers the rollup of the completed minute.
    metrics.sample_and_store(now=base + 60)
    series = metrics.history("24h", now=base + 60)
    points = [t for t, v in zip(series["ts"], series["cpu"]) if v is not None]
    assert points == [float(base)]
    # Raw rows older than 48h are pruned on a later rollup.
    metrics.sample_and_store(now=base + 49 * 3600)
    raw = metrics.history("1h", now=base + 49 * 3600)
    points = [t for t, v in zip(raw["ts"], raw["cpu"]) if v is not None]
    assert points == [float(base + 49 * 3600)]
    metrics.close()


def test_history_rejects_unknown_range(tmp_path: Path) -> None:
    metrics = _metrics(tmp_path)
    with pytest.raises(KeyError):
        metrics.history("3h", now=1000.0)
    metrics.close()

"""
demo_data.py
------------
Deterministic simulated events for VIPER Vision demo mode.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Tuple

from dashboard.api.models import AlertEvent


def build_demo_dataset() -> Tuple[List[AlertEvent], List[Dict[str, Any]]]:
    now = time.time()
    alerts: List[AlertEvent] = []

    def add(
        offset: int,
        detector: str,
        severity: str,
        src: str,
        dst: str | None,
        port: int | None,
        description: str,
        protocol: str | None = None,
        **evidence: Any,
    ) -> None:
        alerts.append(
            AlertEvent(
                alert_id=f"demo-{len(alerts) + 1:03d}",
                timestamp=now + offset,
                severity=severity,
                detector=detector,
                src_ip=src,
                dst_ip=dst,
                dst_port=port,
                protocol=protocol or _protocol_for(detector, port),
                title="Repeated connection attempts" if detector == "brute_force" else detector.replace("_", " ").title(),
                description=description,
                evidence=evidence,
                recommended_action="Demo data: validate the pattern in your authorized lab before taking action.",
            )
        )

    # 1 to 7 days ago
    add(-561600, "port_scan", "MEDIUM", "198.51.100.14", "10.0.0.12", 80, "Port scan detected: 16 unique ports probed within sliding window", unique_ports=16, sample_ports=[21, 22, 25, 80, 110, 443, 8080, 8443])
    add(-475200, "brute_force", "HIGH", "203.0.113.91", "10.0.0.30", 22, "Repeated connection attempts to SSH: 14 in 30 seconds; authentication outcome unknown", attempts=14, target_port=22)
    add(-432000, "anomaly", "LOW", "10.0.0.64", "10.0.0.5", 443, "Anomalous traffic pattern: inter_arrival=1.8ms (mean=24.5ms, z=2.9)", protocol="TCP", anomalies=["inter_arrival=1.8ms (mean=24.5ms, z=2.9)"], samples=112)
    add(-345600, "udp_flood", "HIGH", "198.51.100.62", "10.0.0.1", 123, "UDP flood: 175 pkt/s (threshold 100)", rate_pps=175, threshold_pps=100)
    add(-259200, "port_scan", "HIGH", "203.0.113.44", None, 445, "Host sweep detected: 19 unique targets probed on port 445", scan_type="host_sweep", unique_targets=19, sample_targets=["10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.15", "10.0.0.20", "10.0.0.25"], target_port=445)
    add(-216000, "syn_flood", "HIGH", "198.51.100.23", "10.0.0.15", 443, "SYN flood: 210 pkt/s (threshold 100)", rate_pps=210, threshold_pps=100)
    add(-172800, "icmp_flood", "MEDIUM", "192.0.2.84", "10.0.0.10", None, "ICMP flood: 118 pkt/s (threshold 100)", rate_pps=118, threshold_pps=100)
    add(-129600, "brute_force", "HIGH", "203.0.113.105", "10.0.0.35", 3389, "Repeated connection attempts to RDP: 16 in 30 seconds; authentication outcome unknown", attempts=16, target_port=3389)
    add(-108000, "anomaly", "LOW", "10.0.0.48", "10.0.0.2", 53, "Anomalous traffic pattern: pkt_size=512B (mean=74B, z=3.1)", protocol="UDP", anomalies=["pkt_size=512B (mean=74B, z=3.1)"], samples=86)

    # 6 to 24 hours ago
    add(-79200, "port_scan", "HIGH", "192.0.2.41", "10.0.0.22", 22, "Port scan detected: 28 unique ports probed within sliding window", unique_ports=28, sample_ports=[21, 22, 23, 25, 53, 80, 111, 139, 443, 445, 3306, 5432])
    add(-68400, "brute_force", "MEDIUM", "203.0.113.88", "10.0.0.30", 22, "Repeated connection attempts to SSH: 11 in 30 seconds; authentication outcome unknown", attempts=11, target_port=22)
    add(-57600, "syn_flood", "CRITICAL", "198.51.100.99", "10.0.0.15", 80, "SYN flood: 390 pkt/s (threshold 100)", rate_pps=390, threshold_pps=100)
    add(-46800, "udp_flood", "HIGH", "10.0.0.71", "10.0.0.1", 53, "UDP flood: 245 pkt/s (threshold 100)", rate_pps=245, threshold_pps=100)
    add(-39600, "anomaly", "MEDIUM", "10.0.0.42", "10.0.0.18", 8080, "Anomalous traffic pattern: pkt_size=1380B (mean=122B, z=4.0)", protocol="TCP", anomalies=["pkt_size=1380B (mean=122B, z=4.0)"], samples=104)
    add(-32400, "icmp_flood", "HIGH", "198.51.100.77", "10.0.0.10", None, "ICMP flood: 152 pkt/s (threshold 100)", rate_pps=152, threshold_pps=100)
    add(-25200, "port_scan", "MEDIUM", "192.0.2.67", None, 22, "Host sweep detected: 14 unique targets probed on port 22", scan_type="host_sweep", unique_targets=14, sample_targets=["10.0.0.10", "10.0.0.14", "10.0.0.20", "10.0.0.30", "10.0.0.31"], target_port=22)

    # 1 to 6 hours ago
    add(-19800, "brute_force", "HIGH", "203.0.113.105", "10.0.0.35", 3389, "Repeated connection attempts to RDP: 21 in 30 seconds; authentication outcome unknown", attempts=21, target_port=3389)
    add(-16200, "brute_force", "HIGH", "203.0.113.105", "10.0.0.35", 3389, "Repeated connection attempts to RDP: 17 in 30 seconds; authentication outcome unknown", attempts=17, target_port=3389)
    add(-14400, "syn_flood", "HIGH", "198.51.100.23", "10.0.0.15", 443, "SYN flood: 185 pkt/s (threshold 100)", rate_pps=185, threshold_pps=100)
    add(-12600, "udp_flood", "MEDIUM", "10.0.0.55", "10.0.0.1", 53, "UDP flood: 124 pkt/s (threshold 100)", rate_pps=124, threshold_pps=100)
    add(-10800, "port_scan", "HIGH", "203.0.113.44", "10.0.0.20", 80, "Port scan detected: 35 unique ports probed within sliding window", unique_ports=35, sample_ports=[20, 21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 3306, 8080])
    add(-8400, "anomaly", "LOW", "10.0.0.64", None, None, "Anomalous traffic pattern: inter_arrival=2.1ms (mean=22.0ms, z=2.7)", anomalies=["inter_arrival=2.1ms (mean=22.0ms, z=2.7)"], samples=79)
    add(-6600, "icmp_flood", "HIGH", "198.51.100.77", "10.0.0.10", None, "ICMP flood: 178 pkt/s (threshold 100)", rate_pps=178, threshold_pps=100)
    add(-4800, "brute_force", "MEDIUM", "192.0.2.118", "10.0.0.40", 5432, "Repeated connection attempts to PostgreSQL: 12 in 30 seconds; authentication outcome unknown", attempts=12, target_port=5432)

    # 15 to 60 minutes ago
    add(-3300, "port_scan", "HIGH", "192.0.2.41", None, 445, "Host sweep detected: 24 unique targets probed on port 445", scan_type="host_sweep", unique_targets=24, sample_targets=["10.0.0.10", "10.0.0.12", "10.0.0.15", "10.0.0.20", "10.0.0.25", "10.0.0.30", "10.0.0.35"], target_port=445)
    add(-2880, "syn_flood", "CRITICAL", "198.51.100.23", "10.0.0.15", 443, "SYN flood: 465 pkt/s (threshold 100)", rate_pps=465, threshold_pps=100)
    add(-2520, "brute_force", "HIGH", "203.0.113.88", "10.0.0.30", 22, "Repeated connection attempts to SSH: 19 in 30 seconds; authentication outcome unknown", attempts=19, target_port=22)
    add(-2460, "brute_force", "HIGH", "203.0.113.88", "10.0.0.30", 22, "Repeated connection attempts to SSH: 22 in 30 seconds; authentication outcome unknown", attempts=22, target_port=22)
    add(-2100, "udp_flood", "HIGH", "10.0.0.55", "10.0.0.1", 53, "UDP flood: 215 pkt/s (threshold 100)", rate_pps=215, threshold_pps=100)
    add(-1740, "anomaly", "MEDIUM", "10.0.0.42", "10.0.0.18", 443, "Anomalous traffic pattern: pkt_size=1420B (mean=130B, z=4.1)", protocol="TCP", anomalies=["pkt_size=1420B (mean=130B, z=4.1)"], samples=120)
    add(-1440, "icmp_flood", "MEDIUM", "192.0.2.84", "10.0.0.10", None, "ICMP flood: 126 pkt/s (threshold 100)", rate_pps=126, threshold_pps=100)
    add(-1140, "port_scan", "MEDIUM", "203.0.113.44", "10.0.0.28", 8080, "Port scan detected: 17 unique ports probed within sliding window", unique_ports=17, sample_ports=[80, 443, 3000, 5000, 8000, 8080, 8443, 9000])
    add(-960, "anomaly", "LOW", "10.0.0.64", "10.0.0.5", 53, "Anomalous traffic pattern: burst_ratio=2.8 (baseline=1.1, z=2.6)", protocol="UDP", anomalies=["burst_ratio=2.8 (baseline=1.1, z=2.6)"], samples=64)

    # Last 15 minutes
    add(-840, "brute_force", "HIGH", "203.0.113.105", "10.0.0.35", 3389, "Repeated connection attempts to RDP: 15 in 30 seconds; authentication outcome unknown", attempts=15, target_port=3389)
    add(-720, "port_scan", "HIGH", "203.0.113.44", "10.0.0.20", 22, "Port scan detected: 32 unique ports probed within sliding window", unique_ports=32, sample_ports=[21, 22, 23, 25, 53, 80, 110, 139, 143, 443])
    add(-600, "syn_flood", "CRITICAL", "198.51.100.23", "10.0.0.15", 443, "SYN flood: 420 pkt/s (threshold 100)", rate_pps=420, threshold_pps=100)
    add(-540, "udp_flood", "HIGH", "10.0.0.55", "10.0.0.1", 53, "UDP flood: 188 pkt/s (threshold 100)", rate_pps=188, threshold_pps=100)
    add(-480, "brute_force", "HIGH", "203.0.113.88", "10.0.0.30", 22, "Repeated connection attempts to SSH: 18 in 30 seconds; authentication outcome unknown", attempts=18, target_port=22)
    add(-450, "brute_force", "HIGH", "203.0.113.88", "10.0.0.30", 22, "Repeated connection attempts to SSH: 24 in 30 seconds; authentication outcome unknown", attempts=24, target_port=22)
    add(-390, "icmp_flood", "HIGH", "198.51.100.77", "10.0.0.10", None, "ICMP flood: 160 pkt/s (threshold 100)", rate_pps=160, threshold_pps=100)
    add(-330, "port_scan", "HIGH", "192.0.2.41", None, 22, "Host sweep detected: 22 unique targets probed on port 22", scan_type="host_sweep", unique_targets=22, sample_targets=["10.0.0.10", "10.0.0.11", "10.0.0.15", "10.0.0.20", "10.0.0.25", "10.0.0.30"], target_port=22)
    add(-270, "anomaly", "MEDIUM", "10.0.0.42", None, None, "Anomalous traffic pattern: pkt_size=1400B (mean=118, z=4.2)", anomalies=["pkt_size=1400B (mean=118, z=4.2)"], samples=98)
    add(-210, "anomaly", "LOW", "10.0.0.48", "10.0.0.12", 443, "Anomalous traffic pattern: inter_arrival=2.4ms (mean=20.1ms, z=2.8)", protocol="TCP", anomalies=["inter_arrival=2.4ms (mean=20.1ms, z=2.8)"], samples=72)
    add(-150, "syn_flood", "HIGH", "198.51.100.23", "10.0.0.15", 443, "SYN flood: 132 pkt/s (threshold 100)", rate_pps=132, threshold_pps=100)
    add(-90, "port_scan", "HIGH", "203.0.113.44", "10.0.0.25", 3389, "Port scan detected: 21 unique ports probed within sliding window", unique_ports=21, sample_ports=[22, 80, 135, 139, 445, 1433, 3306, 3389])
    add(-45, "brute_force", "MEDIUM", "192.0.2.118", "10.0.0.40", 5432, "Repeated connection attempts to PostgreSQL: 13 in 30 seconds; authentication outcome unknown", attempts=13, target_port=5432)
    add(-20, "udp_flood", "CRITICAL", "10.0.0.55", "10.0.0.1", 53, "UDP flood: 610 pkt/s (threshold 100)", rate_pps=610, threshold_pps=100)

    packet_stats: List[Dict[str, Any]] = []
    processed = 2400
    for index, offset in enumerate(range(-3540, 1, 60)):
        wave = 1.0 + 0.45 * math.sin(index * 0.35) + 0.25 * math.cos(index * 0.8)
        spike = 1800 if offset in (-2880, -600, -60, 0) else 0
        delta = int(2600 * wave + spike)
        processed += delta
        tcp = int(processed * 0.58)
        udp = int(processed * 0.31)
        icmp = int(processed * 0.08)
        other = processed - tcp - udp - icmp
        packet_stats.append(
            {
                "timestamp": now + offset,
                "received": processed + 12,
                "processed": processed,
                "dropped": 4 if index > 48 else (2 if index > 30 else 0),
                "queued": max(0, int(12 + 8 * math.sin(index * 0.5))),
                "protocol_counts": {"TCP": tcp, "UDP": udp, "ICMP": icmp, "OTHER": other},
                "session_id": "simulated-demo-session",
                "started_at": now - 3600,
                "interface": "Demo lab · simulated",
                "sensor_running": True,
                "capture": {"dropped": 0, "errors": 0},
            }
        )
    return alerts, packet_stats


def _protocol_for(detector: str, port: int | None) -> str:
    if detector == "udp_flood":
        return "UDP"
    if detector == "icmp_flood":
        return "ICMP"
    return "TCP" if detector != "anomaly" else "OTHER"

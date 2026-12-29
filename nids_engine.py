"""
CodeAlpha Task 4 — Network Intrusion Detection System (NIDS) Engine.

Combines:
1. Snort/Suricata-compatible signature matching (`rules/local.rules`).
2. Stateful behavioral anomaly detection (SYN port scan, SSH brute force,
   ICMP flood, suspicious DNS tunneling).
3. Automated response engine (`responder.py`) with safe dry-run default.
4. Visualization generation (`visualize.py`: PNG charts + interactive HTML SOC dashboard).
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from generate_attack_pcap import generate_attack_pcap
from packet_codec import LINKTYPE_ETHERNET, Packet, decode_packet, read_pcap
from responder import AlertEvent, IntrusionResponder
from rule_parser import IDSRule, load_rules
from visualize import generate_dashboard_assets

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

    class _NoColor:
        def __getattr__(self, _: str) -> str:
            return ""

    Fore = Style = _NoColor()  # type: ignore

SEV_COLOR = {
    "CRITICAL": Fore.RED,
    "HIGH": Fore.LIGHTRED_EX,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.CYAN,
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class AnomalyDetector:
    """Sliding-window behavioral detector for multi-packet attacks."""

    def __init__(
        self,
        window_seconds: float = 30.0,
        port_scan_threshold: int = 8,
        ssh_brute_threshold: int = 5,
        icmp_flood_threshold: int = 10,
    ) -> None:
        self.window = window_seconds
        self.port_scan_threshold = port_scan_threshold
        self.ssh_brute_threshold = ssh_brute_threshold
        self.icmp_flood_threshold = icmp_flood_threshold

        self._syn_ports: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._ssh_hits: dict[str, deque[float]] = defaultdict(deque)
        self._icmp_hits: dict[str, deque[float]] = defaultdict(deque)
        self._alerted_keys: set[tuple[str, str]] = set()

    def _prune(self, dq: deque, now: float) -> None:
        while dq and (now - (dq[0][0] if isinstance(dq[0], tuple) else dq[0])) > self.window:
            dq.popleft()

    def inspect(self, pkt: Packet) -> list[AlertEvent]:
        alerts: list[AlertEvent] = []
        ts_iso = datetime.fromtimestamp(pkt.timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # 1. SYN Port Scan
        if pkt.protocol == "TCP" and pkt.tcp_flags == "S" and pkt.dst_port is not None and pkt.src_ip:
            dq = self._syn_ports[pkt.src_ip]
            dq.append((pkt.timestamp, pkt.dst_port))
            self._prune(dq, pkt.timestamp)
            unique_ports = {p for _, p in dq}
            key = ("port_scan", pkt.src_ip)
            if len(unique_ports) >= self.port_scan_threshold and key not in self._alerted_keys:
                self._alerted_keys.add(key)
                alerts.append(
                    AlertEvent(
                        timestamp=ts_iso,
                        sid=2000001,
                        severity="HIGH",
                        classtype="attempted-recon",
                        message=f"ANOMALY TCP SYN Port Scan ({len(unique_ports)} distinct ports in {int(self.window)}s)",
                        protocol="TCP",
                        src_ip=pkt.src_ip,
                        src_port=pkt.src_port,
                        dst_ip=pkt.dst_ip,
                        dst_port=pkt.dst_port,
                        detection_mode="ANOMALY",
                    )
                )

        # 2. SSH Brute Force
        if pkt.protocol == "TCP" and pkt.dst_port == 22 and pkt.src_ip:
            dq_ssh = self._ssh_hits[pkt.src_ip]
            dq_ssh.append(pkt.timestamp)
            self._prune(dq_ssh, pkt.timestamp)
            key = ("ssh_brute", pkt.src_ip)
            if len(dq_ssh) >= self.ssh_brute_threshold and key not in self._alerted_keys:
                self._alerted_keys.add(key)
                alerts.append(
                    AlertEvent(
                        timestamp=ts_iso,
                        sid=2000002,
                        severity="CRITICAL",
                        classtype="attempted-admin",
                        message=f"ANOMALY SSH Brute-Force Attempt ({len(dq_ssh)} connections in {int(self.window)}s)",
                        protocol="TCP",
                        src_ip=pkt.src_ip,
                        src_port=pkt.src_port,
                        dst_ip=pkt.dst_ip,
                        dst_port=22,
                        detection_mode="ANOMALY",
                    )
                )

        # 3. ICMP Flood
        if pkt.protocol == "ICMP" and pkt.icmp_type == 8 and pkt.src_ip:
            dq_icmp = self._icmp_hits[pkt.src_ip]
            dq_icmp.append(pkt.timestamp)
            self._prune(dq_icmp, pkt.timestamp)
            key = ("icmp_flood", pkt.src_ip)
            if len(dq_icmp) >= self.icmp_flood_threshold and key not in self._alerted_keys:
                self._alerted_keys.add(key)
                alerts.append(
                    AlertEvent(
                        timestamp=ts_iso,
                        sid=2000003,
                        severity="HIGH",
                        classtype="denial-of-service",
                        message=f"ANOMALY ICMP Echo Flood ({len(dq_icmp)} packets in {int(self.window)}s)",
                        protocol="ICMP",
                        src_ip=pkt.src_ip,
                        src_port=None,
                        dst_ip=pkt.dst_ip,
                        dst_port=None,
                        detection_mode="ANOMALY",
                    )
                )

        # 4. DNS Tunneling (long high-entropy subdomain)
        if pkt.protocol == "UDP" and pkt.dns_query:
            first_label = pkt.dns_query.split(".", 1)[0]
            entropy = shannon_entropy(first_label)
            if len(first_label) >= 35 and entropy >= 3.5:
                alerts.append(
                    AlertEvent(
                        timestamp=ts_iso,
                        sid=2000004,
                        severity="HIGH",
                        classtype="trojan-activity",
                        message=f"ANOMALY Possible DNS Tunneling (len={len(first_label)}, entropy={entropy:.2f})",
                        protocol="DNS",
                        src_ip=pkt.src_ip,
                        src_port=pkt.src_port,
                        dst_ip=pkt.dst_ip,
                        dst_port=pkt.dst_port,
                        detection_mode="ANOMALY",
                        payload_preview=pkt.dns_query[:80],
                    )
                )

        return alerts


class NIDSEngine:
    def __init__(self, rules: list[IDSRule], responder: IntrusionResponder) -> None:
        self.rules = rules
        self.responder = responder
        self.anomaly = AnomalyDetector()
        self.packets_inspected = 0

    def process_packet(self, pkt: Packet) -> list[AlertEvent]:
        self.packets_inspected += 1
        emitted: list[AlertEvent] = []
        ts_iso = datetime.fromtimestamp(pkt.timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in pkt.payload[:80])

        # Signature-based detection
        for rule in self.rules:
            if rule.matches(pkt):
                event = AlertEvent(
                    timestamp=ts_iso,
                    sid=rule.sid,
                    severity=rule.severity,
                    classtype=rule.classtype,
                    message=rule.msg,
                    protocol=pkt.protocol,
                    src_ip=pkt.src_ip,
                    src_port=pkt.src_port,
                    dst_ip=pkt.dst_ip,
                    dst_port=pkt.dst_port,
                    detection_mode="SIGNATURE",
                    payload_preview=preview,
                )
                emitted.append(self.responder.handle_alert(event))

        # Stateful behavioral anomaly detection
        for anomaly_alert in self.anomaly.inspect(pkt):
            emitted.append(self.responder.handle_alert(anomaly_alert))

        return emitted


def _ingest_suricata_eve(eve_path: Path, responder: IntrusionResponder) -> int:
    """Ingest real Suricata EVE JSON alerts into our responder and dashboard."""
    count = 0
    for line in eve_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("event_type") != "alert":
            continue
        alert_obj = record.get("alert", {})
        sev_num = int(alert_obj.get("severity", 3))
        severity = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}.get(sev_num, "LOW")
        event = AlertEvent(
            timestamp=record.get("timestamp", datetime.now(timezone.utc).isoformat()),
            sid=int(alert_obj.get("signature_id", 0)),
            severity=severity,
            classtype=alert_obj.get("category", "suricata-alert"),
            message=alert_obj.get("signature", "Suricata Alert"),
            protocol=record.get("proto", "TCP"),
            src_ip=record.get("src_ip", ""),
            src_port=record.get("src_port"),
            dst_ip=record.get("dest_ip", ""),
            dst_port=record.get("dest_port"),
            detection_mode="SURICATA_EVE",
        )
        responder.handle_alert(event)
        count += 1
    return count


def _live_capture_stream(interface: str | None, count: int) -> Iterable[tuple[float, bytes, int]]:
    from scapy.all import conf, sniff  # type: ignore

    if platform.system() == "Windows" and not getattr(conf, "use_pcap", False):
        raise RuntimeError(
            "Npcap is not installed. Run with --mode simulate or --mode pcap offline, "
            "or install Npcap / Suricata inside WSL2/Linux for live interface capture."
        )
    frames: list[tuple[float, bytes, int]] = []

    def _on_pkt(p) -> None:
        frames.append((float(p.time), bytes(p), LINKTYPE_ETHERNET))

    sniff(iface=interface, prn=_on_pkt, count=count if count > 0 else 0, store=False)
    return frames


def print_alert(alert: AlertEvent, use_color: bool = True) -> None:
    color = SEV_COLOR.get(alert.severity, "") if use_color and HAS_COLOR else ""
    reset = Style.RESET_ALL if use_color and HAS_COLOR else ""
    print(
        f"{color}[{alert.severity:<8}]{reset} SID:{alert.sid} | {alert.detection_mode:<9} | "
        f"{alert.src_ip} -> {alert.dst_ip} | {alert.message} -> {alert.action_taken}"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="CodeAlpha Network Intrusion Detection System (Task 4).")
    p.add_argument(
        "--mode",
        choices=("simulate", "pcap", "live", "eve"),
        default="simulate",
        help="Input mode: simulate (synthetic multi-stage attack), pcap, live (Scapy), or eve (Suricata eve.json).",
    )
    p.add_argument("-r", "--rules", default=str(Path(__file__).parent / "rules" / "local.rules"))
    p.add_argument("-i", "--input", help="Path to PCAP or Suricata eve.json input file.")
    p.add_argument("--interface", help="Interface for live mode.")
    p.add_argument("--count", type=int, default=0, help="Packet limit in live mode.")
    p.add_argument("--block-threshold", choices=("LOW", "MEDIUM", "HIGH", "CRITICAL"), default="HIGH")
    p.add_argument(
        "--enforce",
        action="store_true",
        help="Actually apply firewall rules (requires Admin/root). Defaults to safe DRY-RUN mode.",
    )
    p.add_argument("--delay", type=float, default=0.0, help="Delay between alerts in seconds (useful for live demo recordings).")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--no-charts", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(__file__).parent
    logs_dir = root / "logs"
    reports_dir = root / "reports"

    rules = load_rules(args.rules)
    responder = IntrusionResponder(
        logs_dir=logs_dir,
        block_threshold=args.block_threshold,
        enforce=args.enforce,
    )
    responder.reset_logs()

    print("=" * 92)
    print("  CodeAlpha Network Intrusion Detection System (NIDS) | Task 4 (Cyber Security)")
    print(f"  Loaded {len(rules)} Snort/Suricata rules from {Path(args.rules).name}")
    print(f"  Mode: {args.mode.upper()} | Response: {'ENFORCE' if args.enforce else 'DRY-RUN (SAFE)'} | Block >= {args.block_threshold}")
    print("=" * 92)

    engine = NIDSEngine(rules=rules, responder=responder)

    if args.mode == "eve":
        if not args.input or not Path(args.input).exists():
            print("[!] Valid --input eve.json path required for eve mode.", file=sys.stderr)
            return 2
        total_alerts = _ingest_suricata_eve(Path(args.input), responder)
        for alert in responder.alerts:
            print_alert(alert, use_color=not args.no_color)
        print(f"\n[*] Ingested {total_alerts} alerts from Suricata EVE log.")
    else:
        if args.mode == "simulate":
            pcap_path = root / "samples" / "attack_traffic.pcap"
            generate_attack_pcap(pcap_path)
            print(f"[*] Simulation mode: generated & scanning {pcap_path}\n")
            stream = read_pcap(pcap_path)
        elif args.mode == "pcap":
            if not args.input or not Path(args.input).exists():
                print("[!] Valid --input <file.pcap> required for pcap mode.", file=sys.stderr)
                return 2
            print(f"[*] Scanning PCAP file: {args.input}\n")
            stream = read_pcap(args.input)
        else:
            try:
                stream = _live_capture_stream(args.interface, args.count)
            except Exception as exc:
                print(f"[!] Live monitoring unavailable on this system: {exc}", file=sys.stderr)
                print("[*] Tip: Run 'python nids_engine.py --mode simulate' for offline detection demo.")
                return 1

        for ts, raw, linktype in stream:
            pkt = decode_packet(raw, timestamp=ts, linktype=linktype)
            alerts = engine.process_packet(pkt)
            for alert in alerts:
                print_alert(alert, use_color=not args.no_color)
                if args.delay > 0:
                    time.sleep(args.delay)

    # Summary
    sev_counts = Counter(a.severity for a in responder.alerts)
    print("\n" + "=" * 72)
    print("NIDS DETECTION & RESPONSE SUMMARY")
    print("=" * 72)
    print(f"Packets inspected : {engine.packets_inspected}")
    print(f"Total alerts      : {len(responder.alerts)}")
    print(
        f"Severity breakdown: CRITICAL={sev_counts['CRITICAL']} | HIGH={sev_counts['HIGH']} | "
        f"MEDIUM={sev_counts['MEDIUM']} | LOW={sev_counts['LOW']}"
    )
    print(f"IPs blocked       : {len(responder.blocked_ips)} ({', '.join(responder.blocked_ips.keys()) or 'none'})")
    print(f"Fast log          : {responder.fast_log}")
    print(f"Alerts JSONL      : {responder.alerts_jsonl}")
    print(f"Blocked IPs JSON  : {responder.blocklist_file}")

    if not args.no_charts:
        png_path, html_path = generate_dashboard_assets(
            alerts=responder.alerts,
            blocked_ips=responder.blocked_ips,
            packets_inspected=engine.packets_inspected,
            rules_loaded=len(rules),
            reports_dir=reports_dir,
        )
        print(f"Dashboard PNG     : {png_path}")
        print(f"Dashboard HTML    : {html_path}")
    print("=" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Automated tests for the CodeAlpha Task 4 NIDS."""

from __future__ import annotations

import json
from pathlib import Path

from generate_attack_pcap import generate_attack_pcap
from nids_engine import NIDSEngine, main
from packet_codec import decode_packet, read_pcap
from responder import AlertEvent, IntrusionResponder, build_firewall_command
from rule_parser import load_rules, parse_rule_line


def test_parse_snort_rule():
    line = 'alert tcp any any -> $HOME_NET 80 (msg:"SQLi"; content:"UNION SELECT"; nocase; sid:1000010; rev:1; priority:1;)'
    rule = parse_rule_line(line)
    assert rule is not None
    assert rule.sid == 1000010
    assert rule.protocol == "TCP"
    assert rule.severity == "CRITICAL"
    assert rule.contents == [(b"UNION SELECT", True)]


def test_load_local_rules():
    rules_path = Path(__file__).parent.parent / "rules" / "local.rules"
    rules = load_rules(rules_path)
    assert len(rules) >= 12


def test_allowlist_and_dryrun_block(tmp_path: Path):
    responder = IntrusionResponder(logs_dir=tmp_path, block_threshold="HIGH", enforce=False)
    allowlisted = AlertEvent(
        timestamp="2026-12-29T10:00:00Z",
        sid=1000010,
        severity="CRITICAL",
        classtype="web-application-attack",
        message="Test",
        protocol="TCP",
        src_ip="127.0.0.1",
        src_port=12345,
        dst_ip="192.168.10.50",
        dst_port=80,
        detection_mode="SIGNATURE",
    )
    assert responder.handle_alert(allowlisted).action_taken == "ALLOWLISTED (SKIPPED)"

    attacker = AlertEvent(
        timestamp="2026-12-29T10:00:01Z",
        sid=1000010,
        severity="CRITICAL",
        classtype="web-application-attack",
        message="SQLi Test",
        protocol="TCP",
        src_ip="203.0.113.77",
        src_port=45678,
        dst_ip="192.168.10.50",
        dst_port=80,
        detection_mode="SIGNATURE",
    )
    assert responder.handle_alert(attacker).action_taken == "DRY_RUN_BLOCKED"
    assert "203.0.113.77" in responder.blocked_ips
    assert "netsh" in " ".join(build_firewall_command("203.0.113.77", "Windows"))
    assert "iptables" in " ".join(build_firewall_command("203.0.113.77", "Linux"))


def test_nids_detects_simulated_attacks(tmp_path: Path):
    rules_path = Path(__file__).parent.parent / "rules" / "local.rules"
    rules = load_rules(rules_path)
    pcap_path = generate_attack_pcap(tmp_path / "attack.pcap")
    responder = IntrusionResponder(logs_dir=tmp_path / "logs", block_threshold="HIGH", enforce=False)
    engine = NIDSEngine(rules=rules, responder=responder)

    for ts, raw, linktype in read_pcap(pcap_path):
        engine.process_packet(decode_packet(raw, timestamp=ts, linktype=linktype))

    sids = {a.sid for a in responder.alerts}
    assert 1000010 in sids  # SQLi UNION SELECT
    assert 1000012 in sids  # XSS
    assert 1000013 in sids  # Path traversal
    assert 1000020 in sids  # Reverse shell
    assert 2000001 in sids  # Stateful SYN port scan
    assert 2000002 in sids  # Stateful SSH brute force
    assert 2000004 in sids  # DNS tunneling
    assert len(responder.blocked_ips) >= 3


def test_cli_simulate_generates_logs_and_dashboard():
    rc = main(["--mode", "simulate", "--no-color"])
    assert rc == 0
    root = Path(__file__).parent.parent
    assert (root / "logs" / "fast.log").exists()
    assert (root / "logs" / "alerts.jsonl").exists()
    assert (root / "reports" / "ids_dashboard.png").exists()
    assert (root / "reports" / "ids_dashboard.html").exists()
    lines = (root / "logs" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 15
    json.loads(lines[0])

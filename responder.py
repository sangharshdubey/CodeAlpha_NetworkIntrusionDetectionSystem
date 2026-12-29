"""
Automated Intrusion Response Module for CodeAlpha Task 4 (NIDS).

Safe-by-default: logs Snort-style `fast.log`, structured `alerts.jsonl`,
maintains a dynamic IP blocklist (`blocked_ips.json`), and generates
Windows/Linux firewall commands in DRY-RUN mode unless `--enforce` is passed.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
DEFAULT_ALLOWLIST = {"127.0.0.1", "::1", "192.168.10.1", "192.168.10.53", "192.168.10.25"}


@dataclass
class AlertEvent:
    timestamp: str
    sid: int
    severity: str
    classtype: str
    message: str
    protocol: str
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    detection_mode: str  # "SIGNATURE" or "ANOMALY"
    action_taken: str = "LOGGED"
    payload_preview: str = ""

    def to_fast_log(self) -> str:
        src = f"{self.src_ip}:{self.src_port}" if self.src_port is not None else self.src_ip
        dst = f"{self.dst_ip}:{self.dst_port}" if self.dst_port is not None else self.dst_ip
        return (
            f"{self.timestamp} [**] [1:{self.sid}:1] {self.message} [**] "
            f"[Classification: {self.classtype}] [Severity: {self.severity}] "
            f"{{{self.protocol}}} {src} -> {dst} [Action: {self.action_taken}]"
        )


def build_firewall_command(ip: str, os_name: str | None = None) -> list[str]:
    """Build a platform-specific firewall drop rule command."""
    # Validate IP strictly before constructing any OS command
    parsed = str(ipaddress.ip_address(ip))
    target_os = (os_name or platform.system()).lower()
    if target_os.startswith("win"):
        rule_name = f"CodeAlpha_NIDS_Block_{parsed.replace(':', '_')}"
        return [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            "action=block",
            f"remoteip={parsed}",
        ]
    return ["iptables", "-A", "INPUT", "-s", parsed, "-j", "DROP"]


class IntrusionResponder:
    def __init__(
        self,
        logs_dir: str | Path,
        block_threshold: str = "HIGH",
        enforce: bool = False,
        block_ttl_seconds: int = 3600,
        allowlist: set[str] | None = None,
    ) -> None:
        self.logs_dir = Path(logs_dir)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.fast_log = self.logs_dir / "fast.log"
        self.alerts_jsonl = self.logs_dir / "alerts.jsonl"
        self.blocklist_file = self.logs_dir / "blocked_ips.json"
        self.actions_log = self.logs_dir / "response_actions.log"
        self.block_threshold = block_threshold.upper()
        self.enforce = enforce
        self.block_ttl_seconds = block_ttl_seconds
        self.allowlist = set(allowlist) if allowlist is not None else set(DEFAULT_ALLOWLIST)
        self.blocked_ips: dict[str, dict] = {}
        self.alerts: list[AlertEvent] = []

    def reset_logs(self) -> None:
        for path in (self.fast_log, self.alerts_jsonl, self.blocklist_file, self.actions_log):
            if path.exists():
                path.unlink()
        self.blocked_ips.clear()
        self.alerts.clear()

    def handle_alert(self, alert: AlertEvent) -> AlertEvent:
        """Record an alert and execute automated response if severity meets threshold."""
        if SEVERITY_ORDER.get(alert.severity, 0) >= SEVERITY_ORDER.get(self.block_threshold, 3):
            if alert.src_ip in self.allowlist:
                alert.action_taken = "ALLOWLISTED (SKIPPED)"
            elif alert.src_ip in self.blocked_ips:
                alert.action_taken = "ALREADY_BLOCKED"
            else:
                alert.action_taken = self._block_ip(alert.src_ip, alert.message, alert.severity)
        else:
            alert.action_taken = "ALERT_LOGGED"

        self.alerts.append(alert)

        with open(self.fast_log, "a", encoding="utf-8") as fh:
            fh.write(alert.to_fast_log() + "\n")

        with open(self.alerts_jsonl, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(alert)) + "\n")

        return alert

    def _block_ip(self, ip: str, reason: str, severity: str) -> str:
        try:
            cmd = build_firewall_command(ip)
        except ValueError:
            return "INVALID_IP_SKIPPED"

        now = time.time()
        mode = "ENFORCED" if self.enforce else "DRY_RUN"
        entry = {
            "ip": ip,
            "reason": reason,
            "severity": severity,
            "mode": mode,
            "command": " ".join(cmd),
            "blocked_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            "expires_at": datetime.fromtimestamp(now + self.block_ttl_seconds, tz=timezone.utc).isoformat(),
        }
        self.blocked_ips[ip] = entry
        self.blocklist_file.write_text(json.dumps(self.blocked_ips, indent=2), encoding="utf-8")

        with open(self.actions_log, "a", encoding="utf-8") as fh:
            fh.write(f"[{entry['blocked_at']}] {mode} BLOCK {ip} | {severity} | {reason} | CMD: {entry['command']}\n")

        if self.enforce:
            res = subprocess.run(cmd, shell=False, capture_output=True, text=True, check=False)
            return "FIREWALL_BLOCKED" if res.returncode == 0 else f"BLOCK_FAILED({res.returncode})"
        return "DRY_RUN_BLOCKED"

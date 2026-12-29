"""
Parser and matcher for Snort/Suricata-style intrusion detection rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from packet_codec import Packet

RULE_HEADER_RE = re.compile(
    r"^(?P<action>alert|log|drop|pass)\s+"
    r"(?P<proto>\w+)\s+"
    r"(?P<src_net>\S+)\s+(?P<src_port>\S+)\s+->\s+"
    r"(?P<dst_net>\S+)\s+(?P<dst_port>\S+)\s*"
    r"\((?P<options>.+)\)\s*$"
)

OPTION_RE = re.compile(r'([a-zA-Z0-9_]+)(?:\s*:\s*("([^"]*)"|[^;]*))?;')

DEFAULT_HOME_NET = [
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
]

PRIORITY_TO_SEVERITY = {
    1: "CRITICAL",
    2: "HIGH",
    3: "MEDIUM",
    4: "LOW",
}


@dataclass
class IDSRule:
    sid: int
    rev: int
    action: str
    protocol: str
    src_net: str
    src_port: str
    dst_net: str
    dst_port: str
    msg: str
    classtype: str = "misc-activity"
    priority: int = 3
    flags: str | None = None
    itype: int | None = None
    contents: list[tuple[bytes, bool]] = field(default_factory=list)  # (needle, nocase)

    @property
    def severity(self) -> str:
        return PRIORITY_TO_SEVERITY.get(self.priority, "MEDIUM")

    def matches(self, pkt: Packet) -> bool:
        if self.protocol not in ("IP", "ANY") and pkt.protocol.upper() != self.protocol:
            return False

        if not _ip_matches(pkt.src_ip, self.src_net) or not _ip_matches(pkt.dst_ip, self.dst_net):
            return False

        if not _port_matches(pkt.src_port, self.src_port) or not _port_matches(pkt.dst_port, self.dst_port):
            return False

        if self.itype is not None and pkt.icmp_type != self.itype:
            return False

        if self.flags is not None:
            if self.flags == "0":
                if pkt.tcp_flags != "":
                    return False
            else:
                if not all(flag in pkt.tcp_flags for flag in self.flags):
                    return False

        if self.contents:
            haystack = pkt.payload
            haystack_lower = haystack.lower()
            for needle, nocase in self.contents:
                if nocase:
                    if needle.lower() not in haystack_lower:
                        return False
                elif needle not in haystack:
                    return False

        return True


def _ip_matches(ip_str: str, rule_net: str) -> bool:
    if rule_net == "any":
        return True
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    negate = rule_net.startswith("!")
    token = rule_net[1:] if negate else rule_net

    if token == "$HOME_NET":
        hit = any(addr in net for net in DEFAULT_HOME_NET)
    elif token == "$EXTERNAL_NET":
        hit = not any(addr in net for net in DEFAULT_HOME_NET)
    else:
        try:
            hit = addr in ipaddress.ip_network(token, strict=False)
        except ValueError:
            hit = False
    return (not hit) if negate else hit


def _port_matches(port: int | None, rule_port: str) -> bool:
    if rule_port == "any":
        return True
    if port is None:
        return False
    if rule_port.startswith("$"):
        return True
    if rule_port.isdigit():
        return port == int(rule_port)
    if ":" in rule_port:
        low, high = rule_port.split(":", 1)
        lo = int(low) if low else 0
        hi = int(high) if high else 65535
        return lo <= port <= hi
    return False


def parse_rule_line(line: str) -> IDSRule | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = RULE_HEADER_RE.match(stripped)
    if not match:
        return None

    options_raw = match.group("options")
    msg = "IDS Alert"
    classtype = "misc-activity"
    priority = 3
    sid = 0
    rev = 1
    flags = None
    itype = None
    contents: list[tuple[bytes, bool]] = []
    last_content_idx: int | None = None

    for opt_match in OPTION_RE.finditer(options_raw):
        key = opt_match.group(1).lower()
        val = opt_match.group(3) if opt_match.group(3) is not None else (opt_match.group(2) or "").strip()

        if key == "msg":
            msg = val
        elif key == "classtype":
            classtype = val
        elif key == "priority" and val.isdigit():
            priority = int(val)
        elif key == "sid" and val.isdigit():
            sid = int(val)
        elif key == "rev" and val.isdigit():
            rev = int(val)
        elif key == "flags":
            flags = val
        elif key == "itype" and val.isdigit():
            itype = int(val)
        elif key == "content":
            contents.append((val.encode("utf-8", errors="ignore"), False))
            last_content_idx = len(contents) - 1
        elif key == "nocase" and last_content_idx is not None:
            raw_bytes, _ = contents[last_content_idx]
            contents[last_content_idx] = (raw_bytes, True)

    return IDSRule(
        sid=sid,
        rev=rev,
        action=match.group("action").lower(),
        protocol=match.group("proto").upper(),
        src_net=match.group("src_net"),
        src_port=match.group("src_port"),
        dst_net=match.group("dst_net"),
        dst_port=match.group("dst_port"),
        msg=msg,
        classtype=classtype,
        priority=priority,
        flags=flags,
        itype=itype,
        contents=contents,
    )


def load_rules(path: str | Path) -> list[IDSRule]:
    rules: list[IDSRule] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        rule = parse_rule_line(line)
        if rule is not None:
            rules.append(rule)
    return rules

# CodeAlpha — Network Intrusion Detection System (Task 4)

**Intern:** Sangharsh Sandesh Dubey  
**Student ID:** `CA/DF1/572068`  
**Domain:** Cyber Security  
**Batch:** 25th December 2026 – 25th January 2027  

---

## Overview

A hybrid **Network Intrusion Detection System (NIDS)** combining:
1. **Snort/Suricata-Compatible Rules & Configs** (`rules/local.rules`, `config/suricata.yaml`, `config/snort.conf`).
2. **Native Python Signature + Anomaly Engine** (`nids_engine.py` & `rule_parser.py`) that parses real Snort/Suricata rule syntax and detects both known attack payloads and stateful multi-packet anomalies (SYN port scan, SSH brute force, ICMP flood, DNS tunneling).
3. **Automated Response Engine** (`responder.py`) with safe **DRY-RUN mode by default** — writes Snort-style `fast.log`, structured `alerts.jsonl`, dynamic `blocked_ips.json`, allowlist protection, and ready-to-run Windows (`netsh`) / Linux (`iptables`) firewall commands.
4. **Threat Analytics & Interactive SOC Dashboard** (`visualize.py` & `dashboard.py`) generating a 4-panel Matplotlib chart (`reports/ids_dashboard.png`) and a searchable HTML dashboard (`reports/ids_dashboard.html`).

---

## Quick Start

```bash
pip install -r requirements.txt

# 1. Run full multi-stage attack simulation + auto-response + dashboard generation
python nids_engine.py --mode simulate

# 2. Launch the local interactive SOC dashboard
python dashboard.py --port 8080
# Open http://127.0.0.1:8080 in your browser

# 3. Scan any custom PCAP file
python nids_engine.py --mode pcap --input samples/attack_traffic.pcap

# 4. Ingest real Suricata EVE JSON alerts
python nids_engine.py --mode eve --input logs/eve.json

# 5. Live monitoring (requires Npcap + Admin on Windows, or root on Linux)
python nids_engine.py --mode live --count 100
```

See [SETUP_SURICATA_SNORT.md](SETUP_SURICATA_SNORT.md) for optional native Suricata/Snort commands on Linux/WSL2.

---

## Safety Note
Automated firewall blocking defaults to **`DRY-RUN`** so it never locks you out or alters your OS firewall rules during testing. Only pass `--enforce` inside an isolated authorized lab VM.

---

## Running Tests

```bash
pytest -v
```

# Running Suricata / Snort With These Rules (Optional Lab Guide)

Our native Python NIDS (`nids_engine.py`) already parses `rules/local.rules` directly on Windows without needing Suricata or Snort installed. If you also want to run the **same exact rules** inside native Suricata or Snort (e.g., on Ubuntu / Kali Linux / WSL2), use the commands below:

## 1. Suricata (Recommended)
```bash
sudo apt update && sudo apt install -y suricata

# Validate our custom rule file
sudo suricata -T -c config/suricata.yaml -S rules/local.rules

# Analyze the simulated attack PCAP offline
suricata -c config/suricata.yaml -S rules/local.rules -r samples/attack_traffic.pcap -l logs/

# Feed Suricata's real EVE JSON alerts into our responder + SOC dashboard!
python nids_engine.py --mode eve --input logs/eve.json
```

## 2. Snort 2.9
```bash
sudo apt update && sudo apt install -y snort

# Test config and rules
sudo snort -T -c config/snort.conf

# Run against our sample PCAP
snort -A console -q -c config/snort.conf -r samples/attack_traffic.pcap -l logs/
```

## 3. Windows Live Monitoring
1. Install [Npcap](https://npcap.com/).
2. Open PowerShell **as Administrator**.
3. Run: `python nids_engine.py --mode live --count 100`
4. Keep `--enforce` **OFF** during testing so firewall rules stay in safe `DRY-RUN` mode.

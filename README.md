<br>
<p align="center">
  <h1 align="center">ðŸ›¡ï¸ NetShield</h1>
  <p align="center">
    <b>AI-Powered Intrusion Detection & Prevention System</b><br>
    Real-time network threat detection using machine learning and automated mitigation
  </p>
  <p align="center">
    <img src="https://img.shields.io/badge/Python-3.9%2B-blue?style=flat-square&logo=python" />
    <img src="https://img.shields.io/badge/TensorFlow-2.13%2B-orange?style=flat-square&logo=tensorflow" />
    <img src="https://img.shields.io/badge/Redis-7.0%2B-red?style=flat-square&logo=redis" />
    <img src="https://img.shields.io/badge/Docker-supported-2496ED?style=flat-square&logo=docker" />
    <img src="https://img.shields.io/badge/License-MIT-green?style=flat-square" />
    <img src="https://img.shields.io/badge/Tests-40%20passed-brightgreen?style=flat-square" />
    <img src="https://img.shields.io/badge/Platform-Linux-lightgrey?style=flat-square&logo=linux" />
  </p>
</p>

---

## Overview

NetShield is a real-time AI-powered **Intrusion Detection & Prevention System (IDPS)** designed for Linux servers and private infrastructures. It continuously monitors live network traffic, analyzes packet behavior using machine learning, detects anomalies and malicious activity, and automatically mitigates threats by blocking suspicious IP addresses through `iptables`.

> **Sub-100ms reaction time** on bare-metal deployments.

---

## Features

| Feature | Description |
|---|---|
| **Real-time packet sniffing** | Deep packet inspection using Scapy with BPF filter support |
| **AI/ML detection** | TensorFlow neural network classifying 7 threat types |
| **Rule-based engine** | Deterministic detection for known attack patterns |
| **Ensemble scoring** | Weighted combination of rule + ML scores for high accuracy |
| **Automated blocking** | Instant IP blocking via a dedicated `iptables` chain |
| **TTL auto-expiry** | Blocked IPs are automatically unblocked after configurable duration |
| **Redis event queue** | All threat events published to Redis for external consumption |
| **Structured JSON logs** | Rotating log files with structured JSON for SIEM integration |
| **IP whitelist** | Trusted IPs are never blocked |
| **Docker support** | Full Docker + Compose deployment included |
| **Dry-run mode** | Safe testing without touching `iptables` |
| **CLI interface** | Full-featured command-line tool |

---

## Architecture

```
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚                        Network Interface                         â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                          â”‚  raw packets
                          â–¼
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚                    Capture Layer (Scapy)                         â”‚
â”‚   PacketSniffer â†’ PacketParser â†’ ParsedPacket                    â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                          â”‚
                          â–¼
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚                   Feature Layer                                  â”‚
â”‚   FeatureExtractor â†’ TrafficAggregator (10s windows)             â”‚
â”‚                    â†’ FlowFeatures (20-dim vector)                â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
           â”‚
     â”Œâ”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”
     â”‚  Detection â”‚
     â”‚   Engine   â”‚
     â””â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”˜
        â”‚      â”‚
        â–¼      â–¼
  â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â” â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
  â”‚  Rules  â”‚ â”‚  TensorFlow  â”‚
  â”‚ Engine  â”‚ â”‚  Neural Net  â”‚
  â””â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”˜ â””â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”˜
       â”‚             â”‚
       â””â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”˜
              â–¼
      â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
      â”‚ ThreatScorer  â”‚  (weighted ensemble)
      â””â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”˜
              â”‚
    â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â–¼â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
    â”‚  score < 0.40     â”‚â”€â”€â–º LOG only
    â”‚  score 0.40â€“0.75  â”‚â”€â”€â–º ALERT + log
    â”‚  score â‰¥ 0.75     â”‚â”€â”€â–º BLOCK + alert + log
    â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
              â”‚
              â–¼
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚                   Mitigation Engine                              â”‚
â”‚   BlocklistManager â†’ IPTablesController â†’ NETSHIELD chain        â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                           â”‚
              â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
              â–¼                         â–¼
       â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”          â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
       â”‚  Redis Queueâ”‚          â”‚  JSON Logger â”‚
       â”‚  (events)   â”‚          â”‚  (log file)  â”‚
       â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜          â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

---

## Detection Capabilities

| Attack Type | Detection Method | Key Signals |
|---|---|---|
| **Port Scan** | Rules + ML | High unique destination ports, high SYN ratio, high port entropy |
| **DDoS** | Rules + ML | Very high packet/byte rate to single target |
| **Brute Force** | Rules + ML | Repeated hits to auth ports (SSH/RDP/FTP/DB) |
| **SYN Flood** | Rules + ML | SYN ratio â‰¥ 90%, very high SYN rate |
| **ICMP Flood** | Rules + ML | ICMP rate exceeds threshold |
| **UDP Flood** | Rules + ML | UDP rate exceeds threshold, high byte rate |
| **Normal** | â€” | Baseline: low rate, few ports, mixed flags |

---

## Quick Start

### Prerequisites
- Linux OS (Ubuntu 20.04+ recommended)
- Python 3.9+
- Root privileges (required for packet capture and iptables)
- Redis (optional â€” system degrades gracefully without it)

### Installation

```bash
# Clone the repository
git clone https://github.com/sinazarezadeh/NetShield.git
cd NetShield

# Run the automated installer
sudo bash scripts/install.sh

# Or manually:
pip install -r requirements.txt
python main.py train          # ~2 min, trains on 350k synthetic samples
sudo python main.py start     # start detection on default interface
```

### Docker (recommended for production)

```bash
cd docker
docker compose up -d
```

---

## Installation Guide

### Linux (Ubuntu / Debian)

```bash
sudo apt-get update
sudo apt-get install -y iptables libpcap-dev python3-pip python3-venv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py train
sudo python main.py start --interface eth0
```

### Linux (RHEL / CentOS / Rocky)

```bash
sudo dnf install -y iptables libpcap-devel python3-pip
pip3 install -r requirements.txt
python3 main.py train
sudo python3 main.py start --interface eth0
```

### macOS (development / testing only)

```bash
brew install libpcap
pip3 install -r requirements.txt
python3 main.py train
# Note: iptables not available on macOS â€” use --dry-run
python3 main.py --dry-run start --interface en0
```

### Windows (WSL2)

```powershell
# Install WSL2 with Ubuntu
wsl --install -d Ubuntu

# Inside WSL:
sudo bash scripts/install.sh
```

---

## Configuration

Edit [`config/netshield.yaml`](config/netshield.yaml) before starting:

```yaml
network:
  interface: "eth0"       # Interface to monitor
  bpf_filter: ""          # Optional BPF filter, e.g. "not port 22"
  promiscuous: false

detection:
  window_size: 10         # Aggregation window in seconds
  ml_threshold: 0.7       # Minimum ML confidence to act on
  ensemble_ml_weight: 0.6
  ensemble_rule_weight: 0.4

mitigation:
  auto_block: true
  block_duration: 3600    # Seconds before auto-unblock (1 hour)
  whitelist:
    - "127.0.0.1"
    - "10.0.0.1"          # Add your trusted IPs here
```

### Configuration Reference

| Key | Default | Description |
|---|---|---|
| `network.interface` | `eth0` | Network interface to sniff |
| `network.bpf_filter` | `""` | BPF filter expression (Tcpdump syntax) |
| `detection.window_size` | `10` | Time window for feature aggregation (seconds) |
| `detection.ml_threshold` | `0.7` | Minimum ML confidence required to act |
| `detection.ensemble_ml_weight` | `0.6` | ML score weight in final ensemble |
| `detection.ensemble_rule_weight` | `0.4` | Rule score weight in final ensemble |
| `mitigation.auto_block` | `true` | Automatically block IPs above block threshold |
| `mitigation.block_duration` | `3600` | Auto-unblock after N seconds |
| `mitigation.whitelist` | `[127.0.0.1]` | IPs that are never blocked |
| `redis.host` | `localhost` | Redis server hostname |
| `redis.port` | `6379` | Redis server port |
| `logging.level` | `INFO` | Log level: DEBUG, INFO, WARNING, ERROR |
| `logging.file` | `logs/netshield.log` | Log file path |
| `logging.json_format` | `true` | Structured JSON logging |
| `thresholds.port_scan_unique_ports` | `20` | Unique ports to trigger port scan |
| `thresholds.ddos_packet_rate` | `1000` | Packets/sec to trigger DDoS detection |
| `thresholds.brute_force_attempts` | `10` | Auth port hits to trigger brute force |
| `thresholds.syn_flood_ratio` | `0.9` | SYN/total-TCP ratio to trigger SYN flood |

---

## CLI Reference

```bash
python main.py [OPTIONS] COMMAND [ARGS]

Options:
  -c, --config PATH   Config file path  [default: config/netshield.yaml]
  --dry-run           Simulate iptables without executing (safe for testing)
```

### Commands

#### `start` â€” Start the detection engine

```bash
sudo python main.py start [--interface eth0]
```

#### `train` â€” Train the ML model

```bash
python main.py train [--epochs 50] [--samples 50000] [--output models/netshield_model.h5]
```

| Option | Default | Description |
|---|---|---|
| `--epochs` | `50` | Training epochs |
| `--samples` | `50000` | Synthetic samples per class (7 classes) |
| `--output` | `models/netshield_model.h5` | Model save path |

#### `evaluate` â€” Evaluate model accuracy

```bash
python main.py evaluate
```

#### `status` â€” Show blocked IPs and Redis stats

```bash
python main.py status
```

#### `blocklist` â€” Manage the IP blocklist manually

```bash
python main.py blocklist list
python main.py blocklist block   192.168.1.100 [--duration 7200]
python main.py blocklist unblock 192.168.1.100
python main.py blocklist flush   # unblock everything (requires confirmation)
```

---

## ML Model

### Architecture

```
Input (20 features)
    â”‚
    â–¼
Dense(128, ReLU) â†’ BatchNorm â†’ Dropout(0.3)
    â”‚
    â–¼
Dense(64, ReLU)  â†’ BatchNorm â†’ Dropout(0.3)
    â”‚
    â–¼
Dense(32, ReLU)
    â”‚
    â–¼
Dense(7, Softmax)  â†’ [normal, port_scan, ddos, brute_force, syn_flood, icmp_flood, udp_flood]
```

### Feature Vector (20 dimensions)

| # | Feature | Description |
|---|---|---|
| 0 | `packet_count` | Total packets in window |
| 1 | `byte_count` | Total bytes transferred |
| 2 | `unique_dst_ips` | Unique destination IP count |
| 3 | `unique_dst_ports` | Unique destination port count |
| 4 | `syn_count` | TCP SYN packet count |
| 5 | `ack_count` | TCP ACK packet count |
| 6 | `fin_count` | TCP FIN packet count |
| 7 | `rst_count` | TCP RST packet count |
| 8 | `icmp_count` | ICMP packet count |
| 9 | `udp_count` | UDP packet count |
| 10 | `tcp_count` | TCP packet count |
| 11 | `avg_packet_size` | Average packet size in bytes |
| 12 | `max_packet_size` | Maximum packet size in bytes |
| 13 | `packet_rate` | Packets per second |
| 14 | `byte_rate` | Bytes per second |
| 15 | `port_entropy` | Shannon entropy of destination ports |
| 16 | `ip_entropy` | Shannon entropy of destination IPs |
| 17 | `syn_ratio` | SYN / total TCP packets |
| 18 | `ack_ratio` | ACK / total TCP packets |
| 19 | `brute_force_port_hits` | Packets to auth ports (SSH/RDP/FTP/DB) |

### Training Data

NetShield generates **synthetic traffic data** based on real-world attack signatures:

- **350,000 total samples** (50,000 per class Ã— 7 classes) by default
- Multiplicative noise added for robustness
- Standardized via z-score normalization (scaler saved alongside model)
- 80/20 train/test split with stratification

---

## Project Structure

```
NetShield/
â”œâ”€â”€ main.py                      # CLI entry point (Click)
â”œâ”€â”€ orchestrator.py              # Main pipeline coordinator
â”œâ”€â”€ requirements.txt
â”œâ”€â”€ setup.py
â”‚
â”œâ”€â”€ netshield/                   # Core library
â”‚   â”œâ”€â”€ config.py                # YAML-driven configuration dataclasses
â”‚   â”œâ”€â”€ capture/
â”‚   â”‚   â”œâ”€â”€ sniffer.py           # Scapy packet capture thread
â”‚   â”‚   â””â”€â”€ packet_parser.py     # Raw packet â†’ ParsedPacket
â”‚   â”œâ”€â”€ features/
â”‚   â”‚   â”œâ”€â”€ extractor.py         # ParsedPacket â†’ PacketFeatures
â”‚   â”‚   â””â”€â”€ aggregator.py        # Time-window aggregation â†’ FlowFeatures
â”‚   â”œâ”€â”€ detection/
â”‚   â”‚   â”œâ”€â”€ rules.py             # Deterministic rule engine
â”‚   â”‚   â”œâ”€â”€ model.py             # TensorFlow model wrapper
â”‚   â”‚   â”œâ”€â”€ threat_scorer.py     # Weighted ensemble scorer
â”‚   â”‚   â””â”€â”€ engine.py            # Orchestrates rules + ML
â”‚   â”œâ”€â”€ mitigation/
â”‚   â”‚   â”œâ”€â”€ iptables.py          # iptables NETSHIELD chain management
â”‚   â”‚   â””â”€â”€ blocklist.py         # TTL blocklist + Redis persistence
â”‚   â”œâ”€â”€ queue/
â”‚   â”‚   â””â”€â”€ redis_queue.py       # Redis event publishing
â”‚   â””â”€â”€ log/
â”‚       â””â”€â”€ logger.py            # Structured JSON logging
â”‚
â”œâ”€â”€ models/
â”‚   â”œâ”€â”€ train.py                 # Synthetic data generation + model training
â”‚   â””â”€â”€ evaluate.py              # Model evaluation + classification report
â”‚
â”œâ”€â”€ tests/                       # 40 unit tests
â”‚   â”œâ”€â”€ test_capture.py
â”‚   â”œâ”€â”€ test_features.py
â”‚   â”œâ”€â”€ test_detection.py
â”‚   â””â”€â”€ test_mitigation.py
â”‚
â”œâ”€â”€ config/
â”‚   â””â”€â”€ netshield.yaml           # Default configuration
â”‚
â”œâ”€â”€ scripts/
â”‚   â”œâ”€â”€ install.sh               # Linux installer
â”‚   â”œâ”€â”€ install_macos.sh         # macOS installer
â”‚   â”œâ”€â”€ install.ps1              # Windows / WSL installer
â”‚   â””â”€â”€ start.sh                 # Start script
â”‚
â””â”€â”€ docker/
    â”œâ”€â”€ Dockerfile
    â””â”€â”€ docker-compose.yml       # NetShield + Redis services
```

---

## Docker Deployment

### Production Deployment

```bash
# Build and start
cd docker
docker compose up -d

# View logs
docker compose logs -f netshield

# Stop
docker compose down
```

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `NETSHIELD_INTERFACE` | `eth0` | Network interface to monitor |

### Custom Config

Mount your config file:
```yaml
# docker-compose.yml (override)
volumes:
  - ./my-config.yaml:/app/config/netshield.yaml:ro
```

---

## Event Format

All events published to Redis (`netshield:events`) and logged to file follow this JSON schema:

### Threat Event
```json
{
  "event": "threat",
  "src_ip": "192.168.1.100",
  "threat_type": "port_scan",
  "score": 0.89,
  "action": "block",
  "description": "Rules[unique_dst_ports=450] ML[port_scan 94%]",
  "ts": 1717632000.123
}
```

### Block Event
```json
{
  "event": "block",
  "src_ip": "192.168.1.100",
  "duration_s": 3600,
  "reason": "Rules[unique_dst_ports=450] ML[port_scan 94%]",
  "ts": 1717632000.456
}
```

---

## Roadmap

### âœ… Phase 1 â€” Core Infrastructure
- [x] Packet sniffing engine (Scapy)
- [x] Rule-based detection (6 attack types)
- [x] Redis event queue
- [x] Structured logging system

### âœ… Phase 2 â€” AI Detection & Mitigation
- [x] TensorFlow ML anomaly detection (7 classes)
- [x] Weighted ensemble scoring
- [x] Automated IP blocking via iptables
- [x] Docker deployment support
- [x] CLI interface

### ðŸ”² Phase 3 â€” Web Dashboard
- [ ] Real-time threat visualization
- [ ] Attack history timeline
- [ ] Live traffic analytics
- [ ] Multi-interface support

### ðŸ”² Phase 4 â€” Distributed Intelligence
- [ ] Federated threat intelligence sharing
- [ ] Self-learning model updates
- [ ] Distributed detection nodes
- [ ] Central management server

---

## Security Notes

- NetShield requires **root** (or `CAP_NET_RAW` + `CAP_NET_ADMIN`) for raw packet capture and iptables management.
- Always add your own management IP to the `whitelist` before enabling `auto_block`.
- The `--dry-run` flag is strongly recommended for initial testing.
- The ML model is trained on synthetic data â€” supplement with real labeled traffic for production hardening.

---

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Run tests: `python -m pytest tests/ -v`
4. Commit and push: `git push origin feature/my-feature`
5. Open a Pull Request

---

## License

MIT License â€” see [LICENSE](LICENSE) for details.

---

<p align="center">
  Built with Python Â· TensorFlow Â· Scapy Â· Redis Â· iptables
</p>


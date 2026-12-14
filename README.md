# Defensive Honeypot Lab

A Python TCP listener and Flask dashboard for studying connection probes in a controlled lab. It records received bytes, remote addresses, ports and timestamps, then summarizes activity by address, port and simple payload categories.

## Components

- `main.py`: threaded listeners on ports 2121, 2222, 8080 and 8443, with text service banners and daily JSON-array logs. Writes are serialized within one listener process and replaced atomically for readers.
- `web_dashboard/dashboard.py`: activity summary, recent payloads and per-address details.
- `honeypot_simulator.py`: configurable synthetic connection generator for systems you own or have explicit permission to test.
- `live_view.py`: terminal view using Rich.
- `analyze_logs.py`: offline activity analysis; accepts current JSON arrays and older newline-delimited records.

The banners imitate service greetings only. SSH, FTP and TLS protocols are not implemented, including on port 8443. Dashboard “risk” labels are simple activity-count heuristics, not validated threat intelligence or evidence of attacker identity. There is no implemented SMS alert integration.

## Run a local lab

```bash
python -m venv .venv
# Activate .venv for your shell.
python -m pip install -r requirements.txt
python main.py
# In another terminal, from the repository root:
python web_dashboard/dashboard.py
```

Open `http://127.0.0.1:5000`. Both services default to loopback; dashboard debug mode is disabled. `python main.py --bind ADDRESS` explicitly selects another interface. Use an isolated lab network if changing that default. `HONEYPOT_LOG_DIR` optionally selects a shared log directory; otherwise paths resolve relative to the repository, independently of the working directory.

The dashboard currently loads Bootstrap and Chart.js from jsDelivr; styling and charts need network access. The Python listener and its local log files do not depend on those assets.

The simulator's `--help` documents its controls. It sends actual TCP traffic, so keep its target on a system you control. A recorded log is not proof of a real external attack. Payload logs may contain sensitive text; do not publish captured data or expose the unauthenticated dashboard to the internet.

## Check the listener/dashboard contract

```bash
python -m unittest discover -s tests -v
# Optional JavaScript rendering regression (Node.js 18+):
node --test tests/dashboard-render.test.cjs
```

The dashboard inserts captured fields with DOM text nodes rather than HTML interpolation. The Node regression uses a minimal DOM harness to exercise this rendering path with a hostile-looking synthetic payload.

Python tests use temporary logs and synthetic addresses to check concurrent record retention, timestamp compatibility, dashboard responses and offline analysis. They do not run the simulator against external systems. The storage is a small single-process lab design: rewriting a growing daily JSON array is not a high-volume logging architecture.

The original project history is retained. No repository-wide license grant is currently included.

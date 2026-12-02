# 🛡️ Network Attack Simulator (Sandbox)

A Python cybersecurity training tool that simulates common network attacks against a **virtual** network
with a firewall and IDS. It's a sandbox: **no real packets are sent**. Every host, service and attack is modelled in memory.

## Features

- Seven attack simulations against four virtual hosts:
  port scan · brute force · DoS · reconnaissance · man-in-the-middle · SQL injection · lateral movement
- Virtual nodes with services, firewall and IDS flags. The IDS raises alerts and DoS degrades response times.
- Interactive CLI menu and a web dashboard with a live log stream (Server-Sent Events)
- Defensive recommendations shown after each attack
- JSON export of results from the CLI

## Requirements

Python 3.10+ and the **standard library only**. There's nothing to `pip install`.

## Run

```bash
python main.py          # web dashboard + interactive CLI menu
python main.py --demo   # web dashboard + runs all 7 attacks automatically
```

The dashboard opens at `http://127.0.0.1:5000` (see `config.py`).

## Project structure

| File | Purpose |
|---|---|
| `main.py` | Entry point: CLI menu, demo mode, JSON export |
| `network_model.py` | Virtual network: nodes, services, firewall/IDS state |
| `attack_engine.py` | The seven attack simulations |
| `logger.py` | In-memory event log with severity levels |
| `gui.py` | Local web server, REST API, SSE log stream, embedded dashboard |
| `config.py` | Tunable constants (timings, payload lists, host/port) |

## Security of the dashboard itself

The dashboard is a local web server, so it is hardened against attacks from other websites open in the same browser:

- Binds to `127.0.0.1` only and answers only to `127.0.0.1` / `localhost` `Host` headers (DNS-rebinding protection)
- No CORS headers. State-changing requests must be `application/json`, which other origins can't send without a CORS preflight that this server never approves
- Every attack request is validated against allow-lists: known attack types, IPs of nodes in the virtual network, existing service names, and bounded integers (DoS duration ≤ 30 s, port range 1–65535)
- Log output is HTML-escaped before rendering; a Content-Security-Policy, `X-Frame-Options: DENY` and `nosniff` are sent

Known limitation: the dashboard's JavaScript is inline, so the CSP has to allow `'unsafe-inline'` scripts.

## Disclaimer

For education only. The simulator models attacker behaviour to teach detection and defence. It doesn't generate network traffic and shouldn't be adapted to do so against systems you aren't authorised to test.

## Author

Apurvaansh Sharma

## License

MIT — see [LICENSE](LICENSE).

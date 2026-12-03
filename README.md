# NetShield
### Advanced Network Intrusion Detection and Prevention System

NetShield is a Python-based cybersecurity project designed to monitor authorized network traffic, identify suspicious activity, record security events, and simulate IP prevention.

## Features

- Network packet monitoring using Scapy
- Port scan detection
- Repeated connection detection
- Traffic spike detection
- Threat severity classification
- SQLite security event database
- Flask-based web dashboard
- REST API endpoints
- Simulated IP blocking and unblocking
- Automated tests using Pytest

## Technology Stack

- Python 3
- Flask
- Scapy
- SQLite
- HTML
- CSS
- JavaScript
- Chart.js
- Pytest

## Project Structure

```text
NetShield/
├── app.py
├── config.py
├── requirements.txt
├── capture/
├── detection/
├── prevention/
├── database/
├── templates/
├── static/
│   ├── css/
│   └── js/
├── tests/
├── reports/
├── README.md
└── .gitignore
```

## Installation

1. Clone the repository.

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

2. Open the project folder.

3. Install dependencies.

```bash
python -m pip install -r requirements.txt
```

4. Start the application.

```bash
python app.py
```

5. Open the dashboard.

```text
http://127.0.0.1:5000
```

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/status | System status |
| GET | /api/events | Security events |
| POST | /api/monitor/start | Start monitoring |
| POST | /api/monitor/stop | Stop monitoring |
| POST | /api/alerts/sync | Synchronize alerts |
| POST | /api/prevention/block | Simulate IP blocking |
| POST | /api/prevention/unblock | Remove simulated block |
| GET | /api/prevention/blocked-ips | View simulated block list |

## Testing

Run automated tests:

```bash
python -m pytest tests/ -v
```

## Security Notice

- Monitor only networks you own or have permission to monitor.
- Packet capture may require Npcap and administrator permissions on Windows.
- IP prevention currently operates in simulation mode.
- No actual operating-system firewall rules are modified.
- Do not expose the development server to public networks.

## Project Status

Development and testing in progress.

## Author

Developed as a cybersecurity learning and portfolio project.
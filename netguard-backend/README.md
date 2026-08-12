# NetGuard AI - Professional Backend

## AI-Powered Real-Time Network Intrusion Detection & Smart Traffic Analyzer

### Academic Year: 2025-2026 | Module: Net Navigators (PFAI + Computer Networks)

---

## Overview

The NetGuard AI Backend is a professional Flask-based server that powers the real-time network security dashboard. It provides:

- **REST API** for all dashboard data
- **WebSocket** for real-time updates
- **AI Model Inference** using Random Forest classifier
- **Packet Capture** simulation for demo purposes
- **GeoIP Lookup** for threat geolocation
- **Alert Management** with threshold-based notifications
- **System Health Monitoring** with resource tracking
- **SQLite Database** for persistent logging

---

## Tech Stack

| Component | Technology | Purpose |
|-----------|-----------|---------|
| **Framework** | Flask 3.0 | Web server and API |
| **Database** | SQLite + SQLAlchemy | Persistent data storage |
| **Real-time** | Flask-SocketIO | WebSocket communication |
| **CORS** | Flask-CORS | Cross-origin resource sharing |
| **Rate Limit** | Flask-Limiter | API rate limiting |
| **AI/ML** | scikit-learn, joblib | Model loading and inference |
| **System** | psutil | System resource monitoring |
| **GeoIP** | geoip2 | IP geolocation |
| **Env Config** | python-dotenv | Environment variables |

---

## Project Structure

```
netguard-backend/
├── app.py                  # Main Flask application
├── run.py                  # Startup script
├── config.py               # Configuration management
├── requirements.txt        # Python dependencies
├── .env                    # Environment variables
├── README.md               # This file
│
├── models/                 # Database Models
│   ├── __init__.py         # SQLAlchemy models (ThreatLog, Alert, etc.)
│
├── services/               # Business Logic
│   ├── __init__.py
│   ├── packet_capture.py   # Network packet capture
│   ├── ai_engine.py        # ML model inference
│   ├── geoip_service.py    # IP geolocation
│   ├── alert_manager.py    # Alert management
│   └── system_monitor.py   # System health monitoring
│
├── utils/                  # Utilities
│   ├── __init__.py
│   └── decorators.py       # Custom decorators
│
├── instance/               # SQLite database (auto-created)
│   └── netguard.db
│
├── models/                 # ML Model files
│   ├── trained/            # Trained model (.pkl)
│   └── geoip/              # GeoIP database (.mmdb)
│
└── tests/                  # Test suite
    └── test_api.py
```

---

## API Endpoints

### Health & Status

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | API information and endpoints |
| GET | `/api/health` | Health check |

### Traffic

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/traffic/current` | Current traffic stats |
| GET | `/api/traffic/history` | Historical traffic data |
| GET | `/api/traffic/protocols` | Protocol distribution |

### Threats

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/threats` | List recent threats |
| GET | `/api/threats/stats` | Threat statistics |
| GET | `/api/threats/<id>` | Get specific threat |
| POST | `/api/threats/classify` | Classify using AI model |
| POST | `/api/threats/explain` | Explain classification |

### Alerts

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/alerts` | List recent alerts |
| GET | `/api/alerts/stats` | Alert statistics |
| POST | `/api/alerts/acknowledge/<id>` | Acknowledge alert |
| POST | `/api/alerts/clear` | Clear alerts |

### System

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/system/health` | System health details |
| GET | `/api/system/history` | System stats history |
| GET | `/api/system/process` | Process information |

### AI Model

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/model/info` | Model information |
| GET | `/api/model/metrics` | Model performance metrics |
| POST | `/api/model/predict` | Run prediction |

### GeoIP

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/geoip/lookup/<ip>` | Lookup IP location |
| POST | `/api/geoip/batch` | Batch IP lookup |

### Blocked IPs

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/blocked` | List blocked IPs |
| POST | `/api/blocked/block` | Block an IP |
| POST | `/api/blocked/unblock/<ip>` | Unblock an IP |

### Capture Control

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/capture/start` | Start packet capture |
| POST | `/api/capture/stop` | Stop packet capture |
| GET | `/api/capture/status` | Capture status |

---

## WebSocket Events

### Client → Server

| Event | Description |
|-------|-------------|
| `connect` | Client connection |
| `subscribe_dashboard` | Subscribe to updates |
| `unsubscribe_dashboard` | Unsubscribe |
| `request_traffic_data` | Request traffic data |
| `request_system_stats` | Request system stats |
| `ping` | Keepalive ping |

### Server → Client

| Event | Description |
|-------|-------------|
| `connected` | Connection confirmed |
| `traffic_update` | Real-time traffic data |
| `threat_detected` | New threat alert |
| `alert` | Security alert |
| `system_update` | System stats update |
| `pong` | Ping response |

---

## Installation

### Prerequisites

- Python 3.11+
- pip

### Setup

1. **Navigate to backend directory:**
```bash
cd netguard-backend
```

2. **Create virtual environment (recommended):**
```bash
python -m venv venv
```

3. **Activate virtual environment:**

Windows:
```bash
venv\Scripts\activate
```

Linux/Mac:
```bash
source venv/bin/activate
```

4. **Install dependencies:**
```bash
pip install -r requirements.txt
```

5. **Run the server:**
```bash
python run.py
```

The server will start on `http://localhost:5000`

---

## Usage

### Development Mode
```bash
python run.py
```

### Production Mode
```bash
python run.py --production
```

### Custom Port
```bash
python run.py --port 8080
```

### All Options
```bash
python run.py --help
```

---

## Configuration

Edit `.env` file to customize:

```env
FLASK_ENV=development
FLASK_DEBUG=True
SECRET_KEY=your-secret-key
DATABASE_URL=sqlite:///instance/netguard.db
MODEL_PATH=models/trained/netguard_model.pkl
GEOIP_DB_PATH=models/geoip/GeoLite2-City.mmdb
```

---

## Database Models

### ThreatLog
- Stores all detected threats with classification
- Fields: timestamp, threat_type, severity, confidence, IPs, ports, GeoIP, features

### TrafficStatistic
- Aggregated traffic metrics
- Fields: packet counts, bandwidth, connections, protocol breakdown

### Alert
- Security alerts with notification tracking
- Fields: title, message, type, severity, acknowledgment

### SystemHealth
- Server resource usage
- Fields: CPU, memory, disk, network I/O

### ModelPerformance
- AI model accuracy metrics
- Fields: accuracy, precision, recall, F1-score

### BlockedIP
- Blocked IP addresses
- Fields: IP, reason, block time, expiry, status

---

## Integration with Frontend

The backend is designed to work with the NetGuard AI React Dashboard:

```
Frontend (React) ←→ Backend (Flask)
     |                    |
     | HTTP/REST          | WebSocket
     |                    |
     | GET /api/traffic   | traffic_update
     | GET /api/threats   | threat_detected
     | GET /api/system    | system_update
     | POST /classify     | alert
```

---

## Demo Mode

For presentations, the backend includes simulation mode that:
- Generates realistic network traffic
- Simulates AI threat classification
- Creates mock GeoIP locations
- Triggers alerts automatically

No real network interface or ML model file is required.

---

## Performance

- **API Response Time**: < 100ms average
- **WebSocket Updates**: Every 1 second
- **Database**: SQLite (lightweight, no external server needed)
- **Memory Usage**: ~50-100MB
- **CPU Usage**: < 5% on standard hardware

---

## Team

| Name | Student ID | Role |
|------|-----------|------|
| Suleman Sajid | 24108184 | AI/ML Model Training |
| Asghar Khan Baloch | 24108153 | Network & Backend Engineer |
| Muhammad Ayaan Ahsan | 24108172 | Real-time Dashboard (Frontend) |
| Hassan Ali | 24108161 | GeoIP Map + Alert System |
| Jam Imtiaz Hussain | 24108165 | Integration, Testing & Presentation |

---

## License

Academic Project - Net Navigators Module 2025-2026

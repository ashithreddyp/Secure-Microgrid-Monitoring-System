 <h1 align="center">Secure Microgrid Monitoring System</h1>

<p align="center">
  Real-Time IoT Monitoring, Intrusion Detection & Cybersecurity Simulation
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white" alt="Flask">
  <img src="https://img.shields.io/badge/MQTT-660066?style=flat-square&logo=mqtt&logoColor=white" alt="MQTT">
  <img src="https://img.shields.io/badge/Socket.IO-010101?style=flat-square&logo=socketdotio&logoColor=white" alt="Socket.IO">
  <img src="https://img.shields.io/badge/NumPy-013243?style=flat-square&logo=numpy&logoColor=white" alt="NumPy">
</p>

<p align="center">
  <a href="#overview">Overview</a> &nbsp;·&nbsp;
  <a href="#features">Features</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#getting-started">Getting Started</a> &nbsp;·&nbsp;
  <a href="#security">Security</a>
</p>

---

## Overview

An IoT-based cybersecurity platform designed to demonstrate real-time microgrid monitoring, intrusion detection, simulated cyberattacks and security event analysis.

The system integrates simulated sensor telemetry with MQTT communication, a dedicated intrusion detection engine and an interactive web dashboard powered by Flask and Socket.IO.

Two independent implementations support **HiveMQ** and **ThingSpeak**, enabling experimentation with different IoT communication environments.

## Features

| Module | Capabilities |
| :--- | :--- |
| Real-Time Monitoring | Continuous sensor simulation and live dashboard updates |
| Intrusion Detection | Threat processing, classification and security alerts |
| Attack Simulation | Eight categories of simulated cybersecurity threats |
| IoT Communication | MQTT publishing and subscription |
| Security Analytics | Attack statistics and event visualization |
| Reporting | Security logs, CSV exports and system reports |
| Authentication | Administrator login and session management |
| Configuration | Environment-based credential management |

## Architecture

```mermaid
flowchart TD
    A[Simulated Microgrid Sensors] --> B[MQTT Communication]

    B --> C[HiveMQ Implementation]
    B --> D[ThingSpeak Implementation]

    C --> E[Flask Application]
    D --> E

    F[Attack Simulation Engine] --> G[Intrusion Detection Engine]
    E --> G

    G --> H[Security Event Processing]

    H --> I[Logs and Reports]
    H --> J[Socket.IO]

    J --> K[Monitoring Dashboard]
```

The diagram represents the logical system architecture. HiveMQ and ThingSpeak operate as alternative application implementations.

## Cybersecurity Simulation

The system includes dedicated routines for the following simulated attack categories.

| Attack Category | Simulation Focus |
| :--- | :--- |
| DDoS | Excessive traffic and service disruption |
| Injection | Malicious or unexpected inputs |
| Replay | Repeated message activity |
| Fuzzing | Abnormal and malformed inputs |
| Session Hijacking | Unauthorized session activity |
| Zero-Day | Previously unidentified threat scenarios |
| Cryptographic Attacks | Cryptographic security threats |
| Firmware Attacks | Embedded device security threats |

These simulations are intended for controlled educational and research environments.

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Real-Time Communication | Flask-SocketIO, Eventlet |
| IoT Messaging | MQTT, Paho MQTT |
| IoT Platforms | HiveMQ, ThingSpeak |
| Numerical Processing | NumPy |
| Configuration | Python-dotenv |
| Version Control | Git, GitHub |

## Project Structure

```text
Secure-Microgrid-Monitoring-System/
├── app.py                  # HiveMQ implementation
├── app1.py                 # ThingSpeak implementation
├── templates/
│   ├── dashboard.html      # Monitoring dashboard
│   └── login.html          # Authentication interface
├── .env.example            # Configuration template
├── .gitignore
├── requirements.txt
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.13
- Git and pip
- An authorized MQTT broker or ThingSpeak environment

### 1. Clone the Repository

```bash
git clone https://github.com/ashithreddyp/Secure-Microgrid-Monitoring-System.git
cd Secure-Microgrid-Monitoring-System
```

### 2. Install Dependencies

```bash
python -m venv .venv
```

Activate the virtual environment.

**Windows**

```cmd
.venv\Scripts\activate
```

**Linux / macOS**

```bash
source .venv/bin/activate
```

Install the required packages.

```bash
python -m pip install -r requirements.txt
```

### 3. Configure Environment Variables

Create a private `.env` file from the provided `.env.example` template.

**Windows**

```cmd
copy .env.example .env
```

**Linux / macOS**

```bash
cp .env.example .env
```

| Configuration | Purpose |
| :--- | :--- |
| `HIVEMQ_*` | HiveMQ connection and authentication settings |
| `THINGSPEAK_*` | ThingSpeak channel and MQTT settings |
| `*_SECRET_KEY` | Flask session configuration |
| `*_ADMIN_USERNAME` | Dashboard login identity |
| `*_ADMIN_PASSWORD` | Dashboard login password |

Replace all required placeholders for the selected implementation with your own authorized configuration.

Never commit the private `.env` file.

### 4. Run the Application

**HiveMQ implementation**

```bash
python app.py
```

**ThingSpeak implementation**

```bash
python app1.py
```

Run only the implementation appropriate for your configured environment.

Open the local application address displayed in the terminal and sign in using your configured credentials.

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| GET | `/` | Monitoring dashboard |
| GET, POST | `/login` | Authentication |
| GET | `/logout` | Session termination |
| GET | `/api/dashboard-data` | Monitoring data |
| GET | `/api/attack-stats` | Attack statistics |
| GET | `/api/download-logs` | Download security logs |
| GET | `/api/export-csv` | Export alert data |
| GET | `/api/system-report` | Generate system report |
| POST | `/api/clear-alerts` | Clear security alerts |

The HiveMQ implementation also includes `/api/debug-sensors`.

## Security

- Environment-based credential management.
- Authenticated dashboard access.
- Private configuration excluded from version control.
- Generated logs and reports excluded from version control.
- No hardcoded credential display in startup messages.

### Validation

- [x] Python syntax validation
- [x] Dependency consistency verification
- [x] Flask-SocketIO initialization
- [x] Both application initialization tests
- [x] Login page HTTP response tests
- [x] Automated credential scan and findings review
- [ ] End-to-end authentication testing
- [ ] Live MQTT integration testing
- [ ] Comprehensive security assessment

This application is an educational prototype and is not intended for production-critical infrastructure.

## Roadmap

- Machine learning-based anomaly detection
- Persistent historical telemetry
- Advanced threat correlation
- Role-based access control
- Enhanced password and session security
- Automated integration testing
- Containerized deployment
- Physical sensor integration

## Ethical Use

This repository is intended for educational research and authorized cybersecurity testing.

Attack simulations must only be performed within isolated environments or systems for which explicit authorization has been obtained.

---

<p align="center">
  <strong>Developed by Ashith Reddy</strong>
</p>

<p align="center">
  <a href="https://github.com/ashithreddyp">GitHub</a>
  &nbsp;·&nbsp;
  <a href="https://www.linkedin.com/in/ashith-reddy/">LinkedIn</a>
</p>

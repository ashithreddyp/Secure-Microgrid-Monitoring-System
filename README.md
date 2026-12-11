\# Secure Microgrid Monitoring System



\## Overview



The Secure Microgrid Monitoring System is an IoT-based cybersecurity monitoring and simulation platform designed to demonstrate real-time microgrid monitoring, intrusion detection, threat analysis and security event management.



The system combines simulated sensor telemetry, MQTT communication, an intrusion detection engine and a web-based monitoring dashboard. It provides two implementations supporting HiveMQ and ThingSpeak for IoT communication.



The project demonstrates the integration of cybersecurity, Internet of Things, real-time web technologies and smart grid infrastructure.



\## Objectives



\- Monitor simulated microgrid sensor data in real time.

\- Demonstrate MQTT-based IoT communication.

\- Identify suspicious activities and potential cybersecurity threats.

\- Simulate multiple categories of cyberattacks in controlled environments.

\- Provide centralized security monitoring and alert management.

\- Generate security logs, CSV exports and system reports.

\- Protect dashboard access through administrator authentication.



\## Key Features



\### Real-Time Microgrid Monitoring



\- Simulated microgrid sensor telemetry.

\- Continuous background data generation.

\- Real-time dashboard updates using Socket.IO.

\- MQTT-based data transmission and reception.

\- Centralized monitoring of system activity.



\### Intrusion Detection System



\- Dedicated intrusion detection engine.

\- Automated threat processing.

\- Security event classification.

\- Attack statistics and alert tracking.

\- Continuous monitoring of simulated suspicious activity.



\### Cybersecurity Simulation



The platform includes simulation routines representing the following attack categories:



| Attack category | Purpose |

|---|---|

| Distributed Denial of Service | Demonstrate excessive traffic and service disruption scenarios. |

| Injection | Represent malicious or unexpected data inputs. |

| Replay | Demonstrate the risks associated with repeated messages. |

| Fuzzing | Represent abnormal and malformed inputs. |

| Session Hijacking | Demonstrate unauthorized session activity scenarios. |

| Zero-Day | Represent previously unidentified threat scenarios. |

| Cryptographic Attacks | Demonstrate simulated cryptographic security threats. |

| Firmware Attacks | Represent threats associated with embedded device firmware. |



These routines are intended for educational cybersecurity simulation rather than validated exploitation of real-world infrastructure.



\### Security Dashboard



\- Real-time sensor monitoring.

\- Security alerts and threat statistics.

\- Attack activity visualization.

\- Administrator login and logout.

\- Security log downloads.

\- CSV alert exports.

\- System report generation.

\- Alert management.



\### Configuration Management



\- Environment-based application configuration.

\- Separate HiveMQ and ThingSpeak credentials.

\- Administrator credentials configured outside the source code.

\- Private environment files excluded from version control.

\- Public environment configuration template.



\## Technology Stack



| Technology | Purpose |

|---|---|

| Python | Backend application and simulation logic |

| Flask | Web application framework |

| Flask-SocketIO | Real-time server-client communication |

| MQTT | IoT messaging protocol |

| Paho MQTT | MQTT client implementation |

| HiveMQ | MQTT broker integration |

| ThingSpeak | IoT platform integration |

| Eventlet | Asynchronous networking |

| NumPy | Numerical processing |

| HTML | Dashboard and login page structure |

| CSS | User interface styling |

| JavaScript | Client-side functionality |

| Python-dotenv | Environment variable management |

| Git | Version control |



\## System Architecture



```text

Simulated Microgrid Sensors

&#x20;           |

&#x20;           v

&#x20;   MQTT Communication

&#x20;           |

&#x20;   +-------+-------+

&#x20;   |               |

&#x20; HiveMQ        ThingSpeak

&#x20;   |               |

&#x20;   +-------+-------+

&#x20;           |

&#x20;           v

&#x20;  Flask Application

&#x20;           |

&#x20;   +-------+--------+

&#x20;   |                |

Intrusion         Attack

Detection         Simulation

Engine            Routines

&#x20;   |                |

&#x20;   +-------+--------+

&#x20;           |

&#x20;           v

&#x20;   Security Processing

&#x20;           |

&#x20;   +-------+--------+

&#x20;   |                |

Security Logs    Flask-SocketIO

and Reports           |

&#x20;                     v

&#x20;             Monitoring Dashboard

```



The diagram represents the logical architecture of the platform. HiveMQ and ThingSpeak are provided through separate application implementations.



\## Project Structure



```text

Secure-Microgrid-Monitoring-System/

|

|-- app.py

|-- app1.py

|-- requirements.txt

|-- .env.example

|-- .gitignore

|-- README.md

|

|-- templates/

&#x20;   |-- dashboard.html

&#x20;   |-- login.html

```



| File | Description |

|---|---|

| app.py | HiveMQ-based application implementation |

| app1.py | ThingSpeak-based application implementation |

| requirements.txt | Python dependencies |

| .env.example | Public environment configuration template |

| .gitignore | Version control exclusion rules |

| dashboard.html | Real-time monitoring dashboard |

| login.html | Administrator authentication interface |



\## Installation and Setup



\### Prerequisites



\- Python 3.13 recommended

\- pip

\- Git

\- MQTT broker or ThingSpeak account

\- Internet connectivity for external IoT services



\### 1. Clone the Repository



```bash

git clone https://github.com/ashithreddyp/Secure-Microgrid-Monitoring-System.git

cd Secure-Microgrid-Monitoring-System

```



\### 2. Create a Virtual Environment



```bash

python -m venv .venv

```



Windows Command Prompt:



```cmd

.venv\\Scripts\\activate

```



Linux or macOS:



```bash

source .venv/bin/activate

```



\### 3. Install Dependencies



```bash

python -m pip install --upgrade pip

pip install -r requirements.txt

```



\### 4. Configure Environment Variables



Create a private `.env` file using the provided `.env.example` template.



Windows:



```cmd

copy .env.example .env

```



Linux or macOS:



```bash

cp .env.example .env

```



Replace the placeholder values with your own authorized configuration.



\### HiveMQ Configuration



| Environment variable | Description |

|---|---|

| HIVEMQ\_SECRET\_KEY | Flask application secret |

| HIVEMQ\_HIVEMQ\_BROKER | MQTT broker hostname |

| HIVEMQ\_HIVEMQ\_PORT | MQTT broker port |

| HIVEMQ\_HIVEMQ\_USER | MQTT username |

| HIVEMQ\_HIVEMQ\_PASS | MQTT password |

| HIVEMQ\_MQTT\_TOPIC\_PUBLISH | Publishing topic |

| HIVEMQ\_MQTT\_TOPIC\_SUBSCRIBE | Subscription topic |

| HIVEMQ\_ADMIN\_USERNAME | Administrator username |

| HIVEMQ\_ADMIN\_PASSWORD | Administrator password |



\### ThingSpeak Configuration



| Environment variable | Description |

|---|---|

| THINGSPEAK\_SECRET\_KEY | Flask application secret |

| THINGSPEAK\_CHANNEL\_ID | ThingSpeak channel identifier |

| THINGSPEAK\_WRITE\_KEY | Channel write API key |

| THINGSPEAK\_READ\_KEY | Channel read API key |

| THINGSPEAK\_MQTT\_USER | MQTT username |

| THINGSPEAK\_MQTT\_PASS | MQTT password |

| THINGSPEAK\_MQTT\_BROKER | MQTT broker hostname |

| THINGSPEAK\_MQTT\_PORT | MQTT broker port |

| THINGSPEAK\_ADMIN\_USERNAME | Administrator username |

| THINGSPEAK\_ADMIN\_PASSWORD | Administrator password |



Configure the environment variables required by the selected application.



Never commit the private `.env` file or use production credentials for cybersecurity simulations.



\## Running the Application



Run only the implementation appropriate for your configured IoT environment.



\### HiveMQ Implementation



```bash

python app.py

```



\### ThingSpeak Implementation



```bash

python app1.py

```



Open the local application address reported in the terminal and authenticate using the configured administrator credentials.



Use an isolated, authorized MQTT environment when running the simulation.



\## Application Endpoints



| Method | Endpoint | Purpose |

|---|---|---|

| GET | / | Monitoring dashboard |

| GET, POST | /login | Administrator authentication |

| GET | /logout | Administrator logout |

| GET | /api/dashboard-data | Dashboard monitoring data |

| GET | /api/download-logs | Security log download |

| GET | /api/export-csv | CSV alert export |

| GET | /api/system-report | System report generation |

| GET | /api/attack-stats | Attack statistics |

| POST | /api/clear-alerts | Alert clearing |



The HiveMQ implementation additionally provides a sensor debugging endpoint at `/api/debug-sensors`.



Real-time communication is handled through Socket.IO.



\## Security Considerations



The project incorporates several measures for configuration and credential protection:



\- Environment-based credential management.

\- Administrator authentication.

\- Exclusion of private configuration files from Git.

\- Exclusion of generated logs and reports from Git.

\- Removal of hardcoded administrator credentials from startup messages.

\- Separation of public configuration templates and private configuration values.



The application is a research and educational prototype. It has not undergone a comprehensive penetration test or production security assessment.



\## Validation



The following checks were completed before the initial public release:



\- Python syntax validation.

\- Dependency consistency verification.

\- Flask-SocketIO initialization.

\- HiveMQ application initialization.

\- ThingSpeak application initialization.

\- HTTP 200 responses from both login pages.

\- Git exclusion verification.

\- Automated credential and sensitive-pattern scanning.



Live MQTT communication and end-to-end authentication require additional validation in a configured environment.



\## Applications



\- IoT cybersecurity research.

\- Smart grid security education.

\- Microgrid monitoring demonstrations.

\- MQTT security experimentation.

\- Intrusion detection demonstrations.

\- Cyberattack simulation laboratories.

\- Academic and engineering projects.



\## Future Enhancements



\- Machine learning-based anomaly detection.

\- Historical telemetry storage and analysis.

\- Advanced threat correlation.

\- Role-based access control.

\- Stronger password hashing and session security.

\- Automated security and integration testing.

\- Containerized deployment.

\- Integration with authorized physical microgrid sensors.

\- Enhanced alert prioritization and incident response.

\- Improved scalability and monitoring capabilities.



\## Ethical Use



This project is intended exclusively for educational, research and authorized cybersecurity testing purposes.



All attack simulation functionality must be used within isolated environments or systems for which explicit authorization has been obtained.



The project is not intended to disrupt operational microgrids, public MQTT infrastructure or third-party systems.



\## Author



\*\*Ashith Reddy\*\*



\- GitHub: https://github.com/ashithreddyp

\- LinkedIn: https://www.linkedin.com/in/ashith-reddy/






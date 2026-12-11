<div align="center">

<img src="logo.png" alt="Threat Intelligence Honeypot Logo" width="140" />

<h1>Threat Intelligence Honeypot</h1>

<p><strong>A lightweight, multi-layered honeypot simulation built with Flask and SQLite.</strong></p>

<p>Simulate attacker-defender interactions locally by capturing, fingerprinting, and scoring behavior across realistic decoy web portals and API endpoints without heavy infrastructure like Redis or Celery. Persistent or high-risk simulated attacks are lured into an interactive deceptive sandbox while smart, debounced threat summaries dispatch asynchronously in the background.</p>

<p>
  <a href="#how-to-run">
    <img src="https://img.shields.io/badge/QUICK%20START-HOW%20TO%20RUN-007EC6?style=for-the-badge&logo=python&logoColor=white&labelColor=454545" alt="How to Run" />
  </a>
  <a href="#how-it-works">
    <img src="https://img.shields.io/badge/ARCHITECTURE-HOW%20IT%20WORKS-2EA043?style=for-the-badge&logo=flask&logoColor=white&labelColor=454545" alt="How It Works" />
  </a>
  <a href="#endpoints">
    <img src="https://img.shields.io/badge/SURFACE-ENDPOINTS-E11D48?style=for-the-badge&logo=sqlite&logoColor=white&labelColor=454545" alt="Endpoints" />
  </a>
</p>

<p>
  <a href="#about-the-project">About</a> &middot;
  <a href="#screenshots">Screenshots</a> &middot;
  <a href="#how-it-works">How It Works</a> &middot;
  <a href="#tech-stack">Tech Stack</a> &middot;
  <a href="#endpoints">Endpoints</a> &middot;
  <a href="#how-to-run">How to Run</a>
</p>

<p>
  <img src="https://img.shields.io/badge/python-3.x-E5A93C?style=flat-square&logo=python&logoColor=white" alt="Python 3.x" />
  <img src="https://img.shields.io/badge/flask-3.0.3-38BDF8?style=flat-square&logo=flask&logoColor=white" alt="Flask 3.0.3" />
  <img src="https://img.shields.io/badge/database-SQLite%20WAL-0284C7?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite WAL" />
  <img src="https://img.shields.io/badge/templating-Jinja2-B41717?style=flat-square&logo=jinja&logoColor=white" alt="Jinja2" />
  <img src="https://img.shields.io/badge/analytics-Chart.js-FF6384?style=flat-square&logo=chartdotjs&logoColor=white" alt="Chart.js" />
  <img src="https://img.shields.io/badge/requests-2.31.0-A855F7?style=flat-square&logo=python&logoColor=white" alt="Requests 2.31.0" />
  <img src="https://img.shields.io/badge/port-5000-16A34A?style=flat-square" alt="Port 5000" />
  <br />
  <img src="https://img.shields.io/badge/type-honeypot%20simulation-F97316?style=flat-square" alt="Honeypot Simulation" />
  <img src="https://img.shields.io/badge/concurrency-stdlib%20threading-C08457?style=flat-square&logo=python&logoColor=white" alt="Stdlib Threading" />
  <img src="https://img.shields.io/badge/queue-no%20Redis%20%2F%20Celery-64748B?style=flat-square" alt="No Redis or Celery" />
</p>

</div>

---

## About the Project

> [!NOTE]
> **Simulation Project:** This application is a **honeypot simulation** created for local lab testing, cybersecurity demonstrations, and studying deception workflows. All portals, bank balances, system metrics, shell responses, and internal logs are simulated and self-contained.

**Threat Intelligence Honeypot** simulates a self-contained web and API deception environment designed to operate under strict low-resource constraints. Instead of immediately blocking suspicious traffic, it models how a real honeypot silently fingerprints visitors, tracks interactions, scores malicious intent in real time, and engages high-risk sessions inside a convincing decoy environment so defenders can observe simulated tools, payloads, and credentials.

### Key Capabilities
- **Multi-Surface Decoys**: Exposes realistic corporate admin, banking user, and JSON API authentication targets.
- **Zero Heavy Dependencies**: Uses Python's built-in `threading` and SQLite in WAL mode—no external message brokers, task queues, or database servers needed.
- **Interactive Deception Sandbox**: Traps persistent attackers inside a fake internal portal complete with CRUD user management, wire transfer overrides, system logs, and an interactive simulated shell (`admin@server:~$`).
- **Live Defender Intelligence**: Provides an authenticated analytics dashboard with password frequency analysis, endpoint targeting charts, and per-session chronological timelines.

---

## Screenshots

<table>
  <tr>
    <td align="center" width="50%">
      <img src="Pictures/landing%20page.png" alt="Simulated Banking Landing Page" width="100%" /><br />
      <strong>Decoy Landing Page (<code>/</code>)</strong><br />
      <sub>Simulated retail banking storefront</sub>
    </td>
    <td align="center" width="50%">
      <img src="Pictures/login%20page.png" alt="Simulated User Login Page" width="100%" /><br />
      <strong>User Login Portal (<code>/login</code>)</strong><br />
      <sub>Decoy personal banking sign-in trap</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="Pictures/admin%20login%20page.png" alt="Simulated Corporate Admin Login Page" width="100%" /><br />
      <strong>Corporate Admin Login (<code>/admin</code>)</strong><br />
      <sub>Decoy administrator authentication portal</sub>
    </td>
    <td align="center" width="50%">
      <img src="Pictures/fake%20dashboard.png" alt="Simulated User Account Dashboard" width="100%" /><br />
      <strong>Simulated User Dashboard (<code>/login</code>)</strong><br />
      <sub>Decoy account overview, card details &amp; deposits</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="Pictures/fake%20admin.png" alt="Deceptive Internal Admin Sandbox" width="100%" /><br />
      <strong>Internal Deception Sandbox (<code>/internal/dashboard</code>)</strong><br />
      <sub>Fake admin portal with alerts &amp; interactive shell</sub>
    </td>
    <td align="center" width="50%">
      <img src="Pictures/defenders%20dashboard.png" alt="Defender Threat Intelligence Dashboard" width="100%" /><br />
      <strong>Defender Intelligence Dashboard (<code>/babukuttan</code>)</strong><br />
      <sub>Real-time risk scores, top attackers &amp; event logs</sub>
    </td>
  </tr>
</table>

---

## How It Works

```mermaid
flowchart LR
    A["Incoming Request"] --> B["Session Fingerprinting<br/>(IP + Headers SHA-256)"]
    B --> C["Decoy Surfaces<br/>(/admin, /login, /api/auth)"]
    C --> D["Behavior & Risk Engine<br/>(SQLite WAL Logging)"]
    D -->|"Low Risk"| E["Standard Decoy Errors<br/>(401 / 403)"]
    D -->|"Medium / High Risk"| F["Adaptive Deception<br/>(/internal/dashboard & Fake JWT)"]
    D -->|"Threshold Met"| G["Background Alerting<br/>(Debounced Threads)"]
    D --> H["Defender Intel Dashboard<br/>(/babukuttan)"]
```

1. **Session Fingerprinting (`app/utils/session.py`)**  
   Every request is fingerprinted using a SHA-256 hash of the client IP, `User-Agent`, `Accept-Language`, and `Accept-Encoding` headers, mapped into a deterministic session record in SQLite.

2. **Behavior & Risk Scoring (`app/utils/behavior.py`)**  
   Each action updates the session's cumulative risk score and threat level (`Low` < 5, `Medium` ≥ 5, `High` ≥ 15):
   - **+2** per login attempt (`+10` burst penalty when exceeding 5 attempts in 2 minutes, or 50 for `hydra` user agents)
   - **+15** for API abuse on `/api/auth` or `/api/v1/data`
   - **+20** for accessing `/internal/dashboard`
   - **+50** on decoy admin login success

3. **Adaptive Deception (`app/routes/deception.py`, `app/routes/api_honeypot.py`)**  
   - **API Deception**: Once a session reaches `Medium` or `High` risk, `/api/auth` stops returning `401` and issues a fake JWT token (`200 OK`) to encourage follow-on probing.
   - **Internal Sandbox**: Attackers reaching `/internal/dashboard` interact with a simulated **State Bank Admin Portal** featuring fake user data dumps, balance edits, account deletion, wire transfer overrides (`TXN-*`), system logs, and a simulated terminal—all logged to `behavior_logs`.

4. **Smart Debounced Alerting (`app/utils/alerts.py`)**  
   Detects automated tools (`HYDRA`, `CURL`, `PYTHON SCRIPT`) via `User-Agent` inspection and dispatches threaded initial, sustained, and final consolidated reports (after a 2-second inactivity window) via Telegram and SMTP with retry backoff.

5. **Defender Intelligence Dashboard (`app/routes/dashboard.py`)**  
   Authenticated defenders access `/babukuttan` to inspect total attack counts, active attackers (last hour), risk distribution, top attacker IPs, most frequently tried passwords, endpoint targeting charts, and full per-session timelines.

---

## Tech Stack

| Layer | Technology | Role in Project |
| :--- | :--- | :--- |
| **Web Framework** | Flask `3.0.3` | Modular blueprints (`web`, `api`, `deception`, `dashboard`) & threaded WSGI server |
| **Database** | SQLite (`sqlite3`) | Local persistence (`honeypot.db`) with `PRAGMA journal_mode=WAL` for concurrent writes |
| **Concurrency** | Python `threading` | Non-blocking background alert dispatch & debounced consolidation timers |
| **Security & Hashing** | `werkzeug.security`, `hashlib` | Password hashing for defender accounts & SHA-256/MD5 session fingerprinting |
| **HTTP Client** | `requests` `2.31.0` | Asynchronous outbound webhook delivery for alert notifications |
| **Email Transport** | Python `smtplib` | Outgoing SSL email alert delivery with retry backoff |
| **Frontend & Charts** | Jinja2, HTML/CSS, Vanilla JS, Chart.js | Decoy portals, interactive fake terminal, and defender analytics charts |

---

## Project Structure

```text
HoneyPot/
├── app/
│   ├── __init__.py              # Flask app factory, blueprint registration & error handlers
│   ├── database.py              # SQLite WAL connection & schema initialization
│   ├── routes/
│   │   ├── web_honeypot.py      # Decoy landing (/), admin (/admin), and user (/login) portals
│   │   ├── api_honeypot.py      # Decoy JSON auth (/api/auth) & recon (/api/v1/data) endpoints
│   │   ├── deception.py         # Internal deception sandbox (/internal/*)
│   │   └── dashboard.py         # Defender intelligence dashboard (/babukuttan/*)
│   ├── templates/               # Jinja2 templates for decoys, fake terminal, and intel UI
│   └── utils/
│       ├── session.py           # Header/IP fingerprinting & behavior logging
│       ├── behavior.py          # Heuristic risk scoring & threat level classification
│       └── alerts.py            # Threaded debounced alerting & tool detection
├── config.py                    # Application settings and risk thresholds
├── logo.png                     # Project logo
├── requirements.txt             # Python package dependencies
└── run.py                       # Application entry point (threaded Flask server)
```

---

## Endpoints

### Decoy Surfaces
| Endpoint | Methods | Purpose |
| :--- | :--- | :--- |
| `/` | `GET`, `POST` | Decoy landing page |
| `/admin` | `GET`, `POST` | Fake corporate admin login portal |
| `/login` | `GET`, `POST` | Decoy user/banking login portal |
| `/api/auth` | `POST` | Decoy JSON authentication endpoint (issues fake JWT on `Medium`/`High` risk) |
| `/api/v1/data` | `GET`, `POST` | Decoy API reconnaissance trap (`403` response) |

### Internal Deception Trap (`/internal`)
| Endpoint | Methods | Purpose |
| :--- | :--- | :--- |
| `/internal/dashboard` | `GET` | Fake internal admin portal & terminal (redirects `Low`-risk sessions back to `/`) |
| `/internal/api/users` | `GET`, `POST` | Decoy user data dump & fake backdoor user creation |
| `/internal/api/user/<user_id>` | `PUT`, `DELETE` | Fake user balance edits & account deletion trap |
| `/internal/api/transfer` | `POST` | Decoy wire transfer endpoint returning simulated `TXN-*` IDs |
| `/internal/logs` | `GET` | Fake system logs view |

### Defender Intelligence Views
| Endpoint | Methods | Purpose |
| :--- | :--- | :--- |
| `/babukuttan/login` | `GET`, `POST` | Defender authentication portal |
| `/babukuttan` | `GET` | Live threat intelligence & analytics dashboard |
| `/babukuttan/session/<session_id>` | `GET` | Unified attack & behavior timeline for a specific session |
| `/babukuttan/logout` | `GET` | End defender session |

---

## How to Run

### Prerequisites
- Python 3.x installed on your system

### Setup & Launch

1. **Create a virtual environment** (recommended):
   ```bash
   python -m venv venv
   ```

2. **Activate the virtual environment**:
   - **Windows**:
     ```powershell
     venv\Scripts\activate
     ```
   - **Linux / macOS**:
     ```bash
     source venv/bin/activate
     ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Start the honeypot simulation server**:
   ```bash
   python run.py
   ```
   The server launches in threaded mode on **`http://0.0.0.0:5000`** (accessible locally at `http://127.0.0.1:5000`) and automatically initializes `honeypot.db` on startup.

5. **Simulate attacks & observe telemetry**:
   - **Simulated Targets**: Visit `http://127.0.0.1:5000/`, `/admin`, `/login`, or send JSON `POST` requests to `/api/auth` to trigger risk scoring and the `/internal/dashboard` deception trap.
   - **Defender Dashboard**: Sign in at `http://127.0.0.1:5000/babukuttan/login` to monitor simulated sessions, captured passwords, and event timelines in real time.

---

<div align="center">

Created by [**Dev M John**](https://github.com/devmjohn) for the completion of the **OCSA** course at **Offenso Hackers Academy**


</div>

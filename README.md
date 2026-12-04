# RouteSense AI

RouteSense AI is a network intrusion detection and traffic anomaly analysis system designed for Software-Defined Networking (SDN) environments. This repository represents the **Phase 1 Demonstration Prototype**, featuring a dual-stage machine learning inference engine, an asynchronous FastAPI backend, and an interactive React + TypeScript security operations console.

---

## Phase 1 Scope & Architecture

RouteSense AI employs a hybrid dual-model architecture to evaluate flow-level network telemetry:

1. **Stage 1 — Multi-Class Signature Classifier**: A trained Random Forest (`random_forest_v1.joblib`) that classifies network flows across 7 traffic categories (`BENIGN`, `DDoS`, `PortScan`, `Bot`, `Infiltration`, `Web Attack`, `Brute Force`).
2. **Stage 2 — Unsupervised Anomaly Detector**: An Isolation Forest (`isolation_forest_v1.joblib`) that scores flow unusualness against a calibrated decision threshold to identify zero-day behavior and structural outliers without relying on pre-existing labels.
3. **Operational API**: A FastAPI service providing health diagnostics (`GET /api/health`), flow inference and persistence (`POST /api/predict`), and historical event retrieval (`GET /api/events`).
4. **Operations Console**: A dark-mode cybersecurity dashboard built with React, Vite, and Tailwind CSS, featuring live telemetry, interactive charts, and a synthetic traffic generator.

> [!NOTE]
> **Prototype Demonstration Notice**:
> - **Synthetic Traffic**: The built-in simulation generator produces controlled mathematical flow parameters (`packets`, `bytes`, `duration_us`) to exercise the inference pipeline. These flows are not captured from physical network interfaces or live network wiretaps.
> - **Topology Visualization**: The network topology view is an illustrative representation of a multi-switch SDN environment and does not reflect a live physical OpenFlow controller.
> - **Detection Accuracy**: Stated classification performance is derived from offline benchmark validation splits. Real-world accuracy on enterprise networks requires live calibration and ongoing domain adaptation.

---

## Project Structure

```
Routesense/
├── backend/                  # FastAPI Application
│   ├── main.py               # API endpoints, middleware, and app entry point
│   ├── ml_service.py         # Model loading, validation, and inference pipeline
│   ├── database.py           # SQLite database engine and session management
│   ├── models.py             # SQLAlchemy ORM models (Event persistence)
│   ├── schemas.py            # Pydantic request/response schemas
│   ├── requirements.txt      # Backend runtime dependencies
│   └── tests/
│       └── test_api.py       # Pytest suite for API endpoints
├── frontend/                 # React + TypeScript + Vite Dashboard
│   ├── src/
│   │   ├── api/client.ts     # API client for backend communication
│   │   ├── pages/            # Dashboard pages (Overview, Live Detection, Traffic Analysis, etc.)
│   │   ├── App.tsx           # Layout, navigation, and simulation controller
│   │   └── index.css         # SOC dark-mode theme and typography
│   ├── package.json          # Node dependencies and build scripts
│   └── tailwind.config.js    # Design tokens and color system
├── ml/                       # Machine Learning Artifacts & Training
│   ├── feature_schema.py     # Canonical 4-feature contract and validation logic
│   ├── data_preprocessing.py # Preprocessing pipeline for training datasets
│   ├── models/               # Serialized model bundles (.joblib, .npz, .json)
│   │   ├── random_forest_v1.joblib
│   │   ├── isolation_forest_v1.joblib
│   │   └── ...
│   └── tests/                # Core ML validation tests
├── .gitignore                # Exclusion rules for secrets, builds, and local DBs
└── README.md                 # Project documentation
```

---

## Prerequisites

- **Python**: Version 3.10 to 3.14
- **Node.js**: Version 18+ and `npm`
- **Git**

---

## Backend Setup & Execution

### 1. Create and Activate Virtual Environment

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate    # On Windows: .venv\Scripts\activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Verify Model Artifacts

Ensure the pre-trained model files exist in `ml/models/`:
- `random_forest_v1.joblib`
- `isolation_forest_v1.joblib`

### 4. Start Backend Server

```bash
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

The API will be available at `http://127.0.0.1:8000`. Interactive documentation (Swagger UI) is accessible at `http://127.0.0.1:8000/docs`.

---

## Frontend Setup & Execution

### 1. Install Dependencies

```bash
cd frontend
npm install
```

### 2. Start Development Server

```bash
npm run dev
```

The dashboard will be available at `http://localhost:5173`.

### 3. Build for Production

```bash
npm run build
```

Production assets are emitted to `frontend/dist/`.

### 4. Run Linter

```bash
npm run lint
```

---

## API Endpoints

### `GET /api/health`
Checks backend availability and confirms whether machine learning model bundles are loaded in memory.
```json
{
  "status": "up",
  "models_loaded": true
}
```

### `POST /api/predict`
Ingests a flow record, calculates derived rates, executes dual-stage model inference, and persists the event to SQLite.

**Request Payload:**
```json
{
  "total_packets": 250,
  "total_bytes": 146500,
  "duration_us": 1000000,
  "is_simulated": true
}
```

**Response Payload:**
```json
{
  "features": {
    "total_packets": 250.0,
    "total_bytes": 146500.0,
    "duration_s": 1.0,
    "packets_per_sec": 250.0,
    "bytes_per_sec": 146500.0,
    "avg_packet_size": 586.0
  },
  "rf_prediction": "BENIGN",
  "anomaly_score": 0.6966,
  "anomaly_threshold": 0.6868,
  "is_anomaly": true,
  "status": "ANOMALY_DETECTED",
  "is_simulated": true
}
```

### `GET /api/events?limit=100`
Retrieves chronological history of evaluated flow events from `ryu_controller/routesense.db`.

### Automatic Attack Mitigation Endpoints

- `GET /api/mitigation/config` — Retrieve current mitigation settings (`mitigation_enabled`, `dry_run`, `rf_confidence_threshold`, `consecutive_windows`, `block_duration_sec`, `require_anomaly_support`).
- `POST /api/mitigation/config` — Update mitigation settings (enable/disable automatic mitigation, switch between dry-run and active OpenFlow blocking, adjust thresholds or block duration).
- `GET /api/mitigation/history?limit=100` — Retrieve mitigation action audit history (`Proposed`, `Blocked`, `Failed`, `Unblocked`).
- `GET /api/mitigation/blocked` — Retrieve currently blocked or dry-run proposed 5-tuple flows.
- `POST /api/mitigation/unblock/{flow_id}` — Manually unblock a flow (clears dry-run proposals immediately or queues OpenFlow rule deletion on the Ryu controller).
- `GET /api/mitigation/stats` — Retrieve aggregated detection and mitigation counters.

---

## Automatic Attack Mitigation System (SDN + ML)

RouteSense AI includes a 5-tuple SDN mitigation pipeline integrated across the Ryu controller, FastAPI backend, and React dashboard:

1. **5-Tuple Flow Identification**: `ryu_controller/routesense_controller.py` learns IPv4 5-tuple forwarding entries (`ipv4_src`, `ipv4_dst`, `ip_proto`, `tcp_src`/`tcp_dst` or `udp_src`/`udp_dst`) at priority `10` (with `eth_type` on L2/ARP flows at priority `1`), and `ryu_controller/flow_collector.py` aggregates bidirectional counters per 5-tuple.
2. **Decision Engine (`ryu_controller/mitigation_engine.py`)**: Uses Random Forest attack classification + probability confidence as the primary signal and Isolation Forest as a supporting anomaly signal. Requires configurable confidence (`0.70` default) and consecutive attack windows (`3` default) before mitigating, preventing single-observation or benign false-positive blocking.
3. **Dry-Run Mode (Default)**: By default (`dry_run = true`), confirmed attacks are recorded as `Proposed` in `ryu_controller/routesense.db` and displayed in the dashboard **Mitigation** tab without installing OpenFlow drop rules.
4. **Active OpenFlow Mitigation (`ryu_controller/openflow_mitigator.py`)**: When switched to Active Mode from the **Mitigation** dashboard (after confirming the safety warning), Ryu installs high-priority (`priority=100`) OpenFlow 1.3 drop rules matching only the offending 5-tuple with `hard_timeout` automatic expiration (`60s` default) and supports manual rule removal (`OFPFC_DELETE_STRICT`).

---

## Running Tests

### Ryu Controller & Mitigation Unit / Pipeline Tests
```bash
python3 -m unittest discover -s ryu_controller/tests -p "test_*.py" -v
```

### Backend API Tests
Run the API integration and endpoint test suite:
```bash
./backend/.venv/bin/pytest backend/tests/ -v
# Or from the backend directory:
cd backend && pytest tests/ -v
```

### Core Machine Learning Tests
Run the feature schema validation and Isolation Forest score invariant tests:
```bash
./backend/.venv/bin/pytest ml/tests/test_feature_schema.py ml/tests/test_isolation_forest.py -v
```

### Live SDN Integration Testing (Linux / Mininet + Open vSwitch)
Run on a Linux host/VM with Mininet, Open vSwitch, and Ryu installed:

1. **Start Ryu Controller**:
   ```bash
   ryu-manager ryu_controller/routesense_controller.py
   ```
2. **Start FastAPI Backend & React Frontend**:
   ```bash
   ./backend/.venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
   cd frontend && npm run dev
   ```
3. **Launch Mininet Topology**:
   ```bash
   sudo mn --topo single,3 --mac --switch ovsk,protocols=OpenFlow13 --controller remote,ip=127.0.0.1,port=6653
   ```
4. **Verify Benign Traffic & 5-Tuple Isolation**:
   - In Mininet, run normal traffic (e.g., `h1 ping -c 5 h2` or `iperf` on a legitimate port) and verify traffic passes without mitigation.
5. **Verify Dry-Run & Active Mitigation**:
   - Generate sustained single-flow attack traffic (e.g., `h1 hping3 -S -p 80 --fast 10.0.0.2` or `iperf -u -b 50M`).
   - Confirm `Proposed` mitigation entries appear in the **Mitigation** dashboard while traffic still flows in dry-run mode.
   - Switch to **Active Blocking** in the dashboard, verify OpenFlow drop rule installation with `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` (`priority=100`, 5-tuple match, `actions=drop`), verify another flow from `h1` to `h3` (or another port) remains unaffected, and verify automatic expiration or manual **Unblock** removes the drop rule.

---

## Synthetic Traffic Simulation

The dashboard header includes a simulation controller with cadences of `1.0s`, `2.0s`, and `5.0s`. 
- Clicking **Start** initiates an asynchronous generation loop that submits randomized synthetic flow parameter sets to `POST /api/predict`.
- Events are tagged with `is_simulated: true` and rendered in the Live Detection and Traffic Analysis tables with an explicit `SYNTHETIC` badge.
- Clicking **Stop** safely terminates the timer loop without leaving dangling requests.

---

## Current Limitations & Roadmap

- **Offline Dataset Grounding**: Models are currently trained on benchmark flow captures and require retraining or fine-tuning for specific operational networks.
- **In-Memory Inference**: Real-time packet parsing via DPDK or eBPF/XDP is planned for Phase 2; Phase 1 operates via flow summary ingestion over HTTP.
- **Single-Node SQLite**: Persistence uses local SQLite (`routesense.db`); distributed deployments will transition to PostgreSQL/TimescaleDB.

## Notes

- **ML models:** saved with scikit-learn 1.9.1. The Ryu environment currently runs 1.7.2 (Python 3.10, where 1.9.1 isn't installable). The models load, but detection quality is not yet validated against labelled traffic.
- **Network Topology page:** a static illustration of the Mininet setup (s1, h1, h2), not live controller data.
- **Ryu database:** `ryu_controller/routesense.db` is created at runtime and is not committed.
- **Frontend API address:** copy `frontend/.env.example` to `frontend/.env` and set `VITE_API_BASE_URL` (use the VM's IP if the frontend runs on your Mac).
- **Endpoints:** `/api/events` serves real Ryu detections; `/api/events/simulated` serves simulation data from `/api/predict`.

<div align="center">

# Local AI Security Investigation System

### Network Detection · Event Correlation · Local AI Analysis

**An offline security investigation lab combining Suricata, Zeek, machine learning, n8n, and a locally hosted language model.**

![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-Detection-EF6B00?style=for-the-badge)
![Zeek](https://img.shields.io/badge/Zeek-Network%20Analysis-1E6788?style=for-the-badge)
![n8n](https://img.shields.io/badge/n8n-Automation-EA4B71?style=for-the-badge&logo=n8n&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-Qwen%202.5-111111?style=for-the-badge)

**[Architecture](docs/architecture.md) · [Setup](docs/setup.md) · [Test Evaluation](docs/evaluation.md) · [Suricata Lab](suricata-lab.md)**

</div>

---

## Project Overview

This project assembles network security observations into an investigation with traceable evidence. Suricata alerts, Zeek connections and packet-capture measurements feed an n8n workflow. A local Qwen model interprets the evidence, while deterministic policy and validation govern recommendations and route uncertain cases for review.

| Component | Role |
|---|---|
| Suricata | Signature-based network detection |
| Zeek | Connection metadata and correlation |
| TShark | Packet capture measurements |
| Random Forest | Binary classification of CIC test flows |
| FastAPI | Local access to evidence, model and report storage |
| n8n | Investigation workflow and review queue |
| Ollama / Qwen 2.5 3B | Local evidence interpretation |

---

## Architecture

```mermaid
flowchart LR
    U[Dashboard: upload authorized PCAP] --> A[FastAPI application]
    A --> S[Suricata in Lima VM]
    A --> Z[Zeek connection logs]
    A --> T[TShark flow features]
    T --> ML[Random Forest: experimental scores]
    S --> E[Prepare and correlate evidence]
    Z --> E
    ML --> E
    E --> W[n8n dashboard webhook]
    W --> P[Decision policy]
    P --> Q[Local Qwen via Ollama]
    Q --> V[Validate response]
    V --> R[Save structured report]
    R --> D{Review required?}
    D -->|Yes| H[Pending review entry]
    D -->|No| N[Record without review]
    R --> UI[Dashboard: evidence and report]
```

Suricata, Zeek and the PCAP ML assessment run in the application before n8n receives the evidence. The combined workflow also contains separate manual test branches.

---

## Investigation Results

| Test | Observed result |
|---|---|
| TCP SYN burst | 200 SYN packets in 0.199 seconds, Suricata alert and matching Zeek connection |
| Benign ICMP | Zero alerts and a correlated Zeek flow, recorded as no detection observed |
| Protected IP | Synthetic protected destination detected and routed to review |
| AI validation | Unsupported recommendation and evidence ID rejected |
| ML examples | One true positive, one false positive and one true negative |

The original SYN-burst investigation did not receive an ML prediction. In the newer PCAP workflow, experimental scores are generated for TCP flows but are not used in policy. The previous policy classified the benign ICMP example as suspicious; the updated policy records no detection observed for this test. See [Test Evaluation](docs/evaluation.md) for details and limitations.

---

## Getting Started

The lab was run on macOS using Python 3.14.2, n8n in Docker, Ollama, Zeek, TShark and Suricata. Follow the [setup instructions](docs/setup.md) to configure the services and review table.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn security_api:app --host 127.0.0.1 --port 8001
```

Open `http://127.0.0.1:8001/docs` to inspect the API. Use the combined workflow Manual trigger for the lab examples, or submit a capture in the dashboard. Reports are saved in `reports/`.

Open `http://127.0.0.1:8001/` for the local dashboard. The interface displays saved investigations, evidence, decisions and the recorded model evaluation.

The investigation report view groups source evidence, decision rationale, model assessment, evidence-based narrative, uncertainty and recommended review steps. The original model response is retained separately as unverified audit material. Original JSON records remain available in expandable sections. Use **Print / Save PDF** in a report for a printable view.

The `docs/diagrams/` directory contains system architecture, evidence correlation, model assessment and decision-review diagrams.

## Repository Structure

```text
├── security_api.py                Local investigation API
├── workflow-combined.json        Dashboard and manual test workflow
├── workflow.json                  Earlier exported workflow
├── random_forest_pipeline.joblib  Trained classifier
├── network_anomaly_detection.ipynb
├── evidence/                      PCAPs and pre-generated logs
├── reports/                       Example investigation and evaluation
├── docs/                          Setup, architecture and evaluation
├── lab.rules                      Suricata lab signatures
└── suricata-lab.md                Fixture provenance
```

## Scope

This educational lab accepts authorized offline PCAPs as well as pre-generated logs. PCAP processing uses three lab-specific Suricata rules and scores up to 100 TCP flows using experimental TShark-derived features. Those scores are excluded from security decisions pending validation against CICFlowMeter. AI explanations require human verification. Firewall changes are not implemented. The review table holds pending records and does not provide an approval interface.

Capture provenance is documented in [Suricata Lab](suricata-lab.md). The original CIC-IDS2017 dataset is not included.

---

<div align="center">

**Ramón Moncada**

Network Security · Machine Learning · Local AI

</div>

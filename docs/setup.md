# Setup and operation

The observed environment used macOS, Python 3.14.2, FastAPI 0.167.0, Uvicorn 0.56.0, scikit-learn 1.9.1, pandas 3.1.1, joblib 1.6.0, Suricata 7.0.3, Zeek, TShark, n8n in Docker and Ollama with `qwen2.5:3b`. Exact versions of n8n, Zeek, TShark, Docker and Ollama were not recorded. Use only trusted model files with compatible library versions.

## Start the API

In a Terminal opened in the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn security_api:app --host 127.0.0.1 --port 8000
```

Keep the API running from the repository root. Install TShark and ensure `tshark` is available on PATH. Open `http://127.0.0.1:8000/docs` for the API interface.

Open `http://127.0.0.1:8000/` for the investigation dashboard. By default it reads and writes saved JSON files in this repository's `reports/` folder. Refresh the dashboard to see new reports saved by this API instance.

To share reports with an existing API instance, set `SECURITY_REPORTS_DIR` to the same absolute report directory before starting this API. For example, on the original lab Mac:

```bash
export SECURITY_REPORTS_DIR="$HOME/Documents/network-anomaly-lab/reports"
python -m uvicorn security_api:app --host 127.0.0.1 --port 8001
```

The dashboard's **New investigation** form accepts a PCAP or PCAPNG up to 25 MiB, or a Suricata EVE JSON-lines file and a Zeek `conn.log` in JSON format, each up to 5 MB. Uploaded PCAPs are processed offline by Suricata in the Lima VM, then by local Zeek and TShark. The VM name defaults to `suricata-ids` and can be changed with `SURICATA_LIMA_VM`. The API sends evidence to the n8n workflow `AI SEC Engine - Combined`, where policy, Qwen and validation run before the report is saved. A pending review-table row is created when review is required. The `workflow-combined.json` template references the original `security_review_queue` table and needs its table selection updated for a new n8n installation.

The intake workflow requires a local token. Replace `__INTAKE_TOKEN__` in a private copy of `workflow-combined.json` with a newly generated token, import and publish that copy, and remove the temporary copy. Save the same token in `.intake-token` in the repository root with owner-only permissions. The token is excluded from Git. The current instance has already been configured locally.

ML scores use TCP streams and TShark-derived approximate features. Up to the first 100 TCP flows are scored. These features have not been validated against CICFlowMeter, so scores are experimental and excluded from policy decisions. Non-TCP-only captures receive an unassessed ML result. Suricata uses the included three lab rules and does not provide comprehensive detection coverage. The original capture is retained under the configured report directory in `captures/`, with its SHA-256 recorded in the investigation. The combined workflow also retains the manual fixed-example branches. Each PCAP submission creates a new event ID and, when review is required, a review row, even if the capture was previously submitted. If a run fails after saving a report, check the report and review table before retrying.

## Start Ollama and n8n

Start Ollama and confirm `ollama list` includes `qwen2.5:3b`. Start n8n in Docker with access to the Mac through `host.docker.internal`, then import `workflow-combined.json` in the n8n editor.

Create an n8n data table named `security_review_queue` with string columns `event_id`, `approval_status` and `decision_json`. Select that table in both **If row does not exist** and **Insert row**. The exported table ID refers to the original n8n installation. Existing rows are checked by event ID before insertion.

Execute the workflow with its Manual trigger. The SYN-burst branch reads `evidence/suricata.json`, `evidence/zeek.json` and `evidence/tcp-syn-burst.pcap`. The benign branch reads `evidence/benign-ping/`. The API writes reports into `reports/`. The ML evaluation appears in **Prepare Evaluation Report**. A previously captured evaluation is included in `reports/ml-evaluation.json`.

The included captures and saved logs are examples. See [Suricata lab](../suricata-lab.md) for fixture provenance. The full CIC-IDS2017 dataset is not included. The notebook's original dataset path must be updated before retraining. Fresh-install reproduction has not been verified.

The dashboard webhook feeds the adapted original evidence, policy, Ollama, validation, report and review nodes in the combined workflow. Suricata, Zeek and PCAP-derived ML processing run in the API before n8n receives the investigation. The manual trigger retains the separate CIC evaluation and benign/protected-IP fixture tests; it is not used for dashboard uploads. Some original fixed-fixture nodes remain disconnected for reference.

New investigation narratives use templates populated from recorded evidence and policy. Qwen responses are validated and retained as raw audit material, but model-written prose is not published as the report narrative. Earlier reports retain their original text. Automated checks do not guarantee every conclusion is correct.

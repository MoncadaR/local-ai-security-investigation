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

The dashboard's **New investigation** form accepts a Suricata EVE JSON-lines file and a Zeek `conn.log` in JSON format, each up to 5 MB. The files should come from the same authorized capture. The API sends the prepared evidence to the n8n workflow `Dashboard Security Investigation Intake`, where policy, Qwen and validation run before the report is saved. The imported workflow requires a local intake token. The template `workflow-intake.json` contains a placeholder which must be replaced with a newly generated token before importing it into n8n. Save the same token in `.intake-token` in the repository root with owner-only permissions and publish the workflow. The token is excluded from Git. The intake webhook must be protected and n8n's network exposure restricted appropriately. The current instance has been configured locally.

This workflow accepts pre-generated logs. It does not run Suricata or Zeek on an uploaded PCAP, extract compatible model features, or insert imported investigations into the original review data table. ML is marked unassessed and the report records that analyst review is required. The original n8n workflow continues to run its fixed examples separately.

## Start Ollama and n8n

Start Ollama and confirm `ollama list` includes `qwen2.5:3b`. Start n8n in Docker with access to the Mac through `host.docker.internal`, then import `workflow.json` in the n8n editor.

Create an n8n data table named `security_review_queue` with string columns `event_id`, `approval_status` and `decision_json`. Select that table in both **If row does not exist** and **Insert row**. The exported table ID refers to the original n8n installation. Existing rows are checked by event ID before insertion.

Execute the workflow with its Manual trigger. The SYN-burst branch reads `evidence/suricata.json`, `evidence/zeek.json` and `evidence/tcp-syn-burst.pcap`. The benign branch reads `evidence/benign-ping/`. The API writes reports into `reports/`. The ML evaluation appears in **Prepare Evaluation Report**. A previously captured evaluation is included in `reports/ml-evaluation.json`.

The input captures and saved logs are fixed examples. Reproducing Suricata and Zeek logs requires those tools separately. See [Suricata lab](../suricata-lab.md) for fixture provenance. The full CIC-IDS2017 dataset is not included. The notebook's original dataset path must be updated before retraining. Fresh-install reproduction has not been verified.

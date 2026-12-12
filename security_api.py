from pathlib import Path
import os

import joblib
import pandas as pd
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

app = FastAPI(
    title="Local AI Security Investigation System",
    version="1.0"
)

model_path = Path(__file__).parent / "random_forest_pipeline.joblib"
model = joblib.load(model_path)
reports_directory = Path(os.environ.get("SECURITY_REPORTS_DIR", Path(__file__).parent / "reports")).expanduser()

app.mount("/static", StaticFiles(directory=Path(__file__).parent / "web"), name="static")


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(Path(__file__).parent / "web" / "index.html")


@app.get("/reports")
def list_reports():
    reports_dir = reports_directory
    reports = []
    for path in sorted(reports_dir.glob("investigation-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            investigation = data.get("investigation", {})
            reports.append({"filename": path.name, "report_id": data.get("report_id"),
                            "generated_at": data.get("generated_at"), "investigation": investigation})
        except (OSError, json.JSONDecodeError):
            continue
    return {"reports": reports}


@app.get("/model-evaluation")
def model_evaluation():
    path = Path(__file__).parent / "reports" / "ml-evaluation.json"
    with path.open(encoding="utf-8") as file:
        return json.load(file)


class NetworkFlow(BaseModel):
    flow_duration: float = Field(ge=0)
    forward_packets: int = Field(ge=0)
    backward_packets: int = Field(ge=0)
    packet_length_mean: float = Field(ge=0)
    packet_length_std: float = Field(ge=0)


@app.get("/health")
def health():
    return {
        "status": "running",
        "model": "Random Forest",
        "model_loaded": True
    }


@app.post("/predict")
def predict(flow: NetworkFlow):

    features = pd.DataFrame([{
        "Flow Duration": flow.flow_duration,
        "Total Fwd Packets": flow.forward_packets,
        "Total Backward Packets": flow.backward_packets,
        "Packet Length Mean": flow.packet_length_mean,
        "Packet Length Std": flow.packet_length_std
    }])

    prediction = int(model.predict(features)[0])
    probability = float(model.predict_proba(features)[0][1])

    return {
        "prediction": prediction,
        "classification": "DDoS" if prediction == 1 else "benign",
        "anomaly_score": round(probability, 4),
        "features": features.iloc[0].to_dict()
    }
import json
from datetime import datetime

evidence_dir = Path(__file__).parent / "evidence"


def load_records(filename):
    with open(evidence_dir / filename) as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]


@app.get("/investigate")
def investigate():

    suricata = load_records("suricata.json")
    zeek = load_records("zeek.json")

    alerts = [
        record for record in suricata
        if record.get("event_type") == "alert"
    ]

    investigations = []

    for alert in alerts:

        timestamp = datetime.fromisoformat(
            alert["timestamp"]
        ).timestamp()

        matches = [
            connection for connection in zeek
            if connection.get("id.orig_h") == alert["src_ip"]
            and connection.get("id.resp_h") == alert["dest_ip"]
            and connection.get("id.orig_p") == alert["src_port"]
            and connection.get("id.resp_p") == alert["dest_port"]
            and connection.get("proto") == alert["proto"].lower()
            and abs(connection["ts"] - timestamp) <= 0.001
        ]

        investigations.append({
            "event_id": f"IDS-{alert['flow_id']}",
            "timestamp": alert["timestamp"],
            "source": "tcp-syn-burst.pcap",

            "suricata": {
                "signature_id": alert["alert"]["signature_id"],
                "signature": alert["alert"]["signature"],
                "severity": alert["alert"]["severity"],
                "source_ip": alert["src_ip"],
                "destination_ip": alert["dest_ip"],
                "source_port": alert["src_port"],
                "destination_port": alert["dest_port"],
                "packet_number": alert.get("pcap_cnt")
            },

            "zeek": matches,

            "correlation": {
                "matching_connections": len(matches),
                "verified": len(matches) == 1
            },

            "evidence": [
                {
                    "id": connection["uid"],
                    "source": "zeek.conn",
                    "summary": (
                        f"Connection state: {connection.get('conn_state')}, "
                        f"Originator packets: {connection.get('orig_pkts')}, "
                        f"Responder packets: {connection.get('resp_pkts')}"
                    )
                }
                for connection in matches
            ]
        })

    return {
        "total_alerts": len(alerts),
        "total_zeek_connections": len(zeek),
        "investigations": investigations
    }
import subprocess


@app.get("/traffic-analysis")
def traffic_analysis():

    result = subprocess.check_output([
        "tshark",
        "-r", "evidence/tcp-syn-burst.pcap",
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "tcp.flags"
    ], text=True)

    rows = [
        line.split("\t")
        for line in result.strip().splitlines()
    ]

    timestamps = [float(r[0]) for r in rows]
    duration = max(timestamps) - min(timestamps)

    syn_count = sum(
        int(r[5], 16) == 2 for r in rows
    )

    return {
        "source": "tcp-syn-burst.pcap",
        "total_packets": len(rows),
        "duration_seconds": round(duration, 6),
        "unique_source_ips": len(set(r[1] for r in rows)),
        "unique_destination_ips": len(set(r[2] for r in rows)),
        "unique_source_ports": len(set(r[3] for r in rows)),
        "destination_ports": sorted(set(r[4] for r in rows)),
        "syn_packets": syn_count,
        "syn_percentage": round(
            syn_count / len(rows) * 100, 2
        ),
        "packets_per_second": round(
            len(rows) / duration, 2
        ) if duration else None
    }

@app.get("/ml-assessment")
def ml_assessment():

    data = investigate()
    assessments = []

    for event in data["investigations"]:

        if not event["correlation"]["verified"]:
            assessments.append({
                "event_id": event["event_id"],
                "status": "insufficient_evidence",
                "anomaly_score": None,
                "reason": "No unique Zeek connection"
            })
            continue

        connection = event["zeek"][0]

        forward = connection.get("orig_pkts")
        backward = connection.get("resp_pkts")

        assessment = {
            "event_id": event["event_id"],
            "model": "Random Forest",
            "training_dataset": "CIC-IDS2017",
            "zeek_uid": connection["uid"],
            "forward_packets": forward,
            "backward_packets": backward,
            "anomaly_score": None,
            "classification": None,
            "eligible_for_decision": False
        }

        if forward == 1 and backward == 0:
            assessment.update({
                "status": "outside_training_coverage",
                "reason": (
                    "Single-packet unidirectional flow. "
                    "No equivalent packet-count pattern "
                    "was found in the training source dataset."
                ),
                "recommendation": (
                    "Review Suricata, Zeek and packet-level "
                    "evidence. Additional traffic is required "
                    "for a supported ML assessment."
                )
            })
        else:
            assessment.update({
                "status": "feature_extraction_required",
                "reason": (
                    "Compatible packet length and duration "
                    "features must be extracted before prediction."
                )
            })

        assessments.append(assessment)

    return {
        "assessments": assessments
    }
from datetime import timezone
from uuid import uuid4
from fastapi import HTTPException


@app.post("/save-report")
def save_report(report: dict):

    required_fields = [
        "event_id",
        "timestamp",
        "source",
        "evidence",
        "decision",
        "llm_validation",
        "ai_analysis"
    ]

    missing = [
        field for field in required_fields
        if field not in report
    ]

    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"Missing fields: {missing}"
        )

    decision = report["decision"]

    if not isinstance(decision, dict) or (
        decision.get("firewall_change_permitted") is not False
    ):
        raise HTTPException(
            status_code=422,
            detail="Invalid firewall safety policy"
        )

    reports_dir = reports_directory
    reports_dir.mkdir(exist_ok=True)

    report_id = str(uuid4())

    generated_at = datetime.now(
        timezone.utc
    ).isoformat()

    final_report = {
        "report_id": report_id,
        "report_title":
            "Local AI Security Investigation Report",
        "generated_at": generated_at,
        "investigation": report
    }

    filename = f"investigation-{report_id}.json"

    filepath = reports_dir / filename

    with filepath.open("x", encoding="utf-8") as file:
        json.dump(
            final_report,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    return {
        "status": "saved",
        "report_id": report_id,
        "filename": filename,
        "event_id": report["event_id"],
        "classification": decision.get("classification"),
        "review_required": decision.get("review_required"),
        "generated_at": generated_at
    }
@app.get("/investigate-benign")
def investigate_benign():
    benign_dir = evidence_dir / "benign-ping"

    def read_json_lines(path):
        with path.open(encoding="utf-8") as file:
            return [
                json.loads(line)
                for line in file
                if line.strip()
            ]

    suricata_records = read_json_lines(
        benign_dir / "suricata.json"
    )
    zeek_records = read_json_lines(
        benign_dir / "conn.log"
    )

    alerts = [
        record for record in suricata_records
        if record.get("event_type") == "alert"
    ]

    flows = [
        record for record in suricata_records
        if record.get("event_type") == "flow"
    ]

    investigations = []

    for flow in flows:
        start = datetime.fromisoformat(
            flow["timestamp"]
        ).timestamp()

        matches = [
            connection for connection in zeek_records
            if connection.get("id.orig_h") == flow.get("src_ip")
            and connection.get("id.resp_h") == flow.get("dest_ip")
            and connection.get("proto") == flow.get("proto", "").lower()
            and connection.get("id.orig_p") == flow.get("icmp_type")
            and connection.get("id.resp_p") == flow.get("response_icmp_type")
            and abs(connection["ts"] - start) <= 0.001
        ]

        investigations.append({
            "event_id": f"FLOW-{flow['flow_id']}",
            "timestamp": flow["timestamp"],
            "source": "benign-ping.pcap",
            "suricata_flow": flow,
            "suricata_alert_count": len(alerts),
            "zeek": matches,
            "correlation": {
                "matching_connections": len(matches),
                "verified": len(matches) == 1
            }
        })

    return {
        "total_alerts": len(alerts),
        "total_zeek_connections": len(zeek_records),
        "investigations": investigations
    }


class EvidenceSubmission(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    suricata_log: str = Field(min_length=1, max_length=5_000_000)
    zeek_log: str = Field(min_length=1, max_length=5_000_000)


def parse_json_lines(text, label):
    records = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=422, detail=f"{label}, line {number}: invalid JSON") from exc
        if not isinstance(record, dict):
            raise HTTPException(status_code=422, detail=f"{label}, line {number}: expected a JSON object")
        records.append(record)
    if not records:
        raise HTTPException(status_code=422, detail=f"{label} contains no records")
    return records


def prepare_import(submission: EvidenceSubmission, *, allow_empty_zeek=False):
    suricata = parse_json_lines(submission.suricata_log, "Suricata log")
    zeek = [] if allow_empty_zeek and not submission.zeek_log.strip() else parse_json_lines(submission.zeek_log, "Zeek log")
    if not all(isinstance(r.get("event_type"), str) for r in suricata):
        raise HTTPException(status_code=422, detail="Suricata records must include event_type")
    if not all(all(k in r for k in ("ts", "uid", "id.orig_h", "id.resp_h", "proto")) for r in zeek):
        raise HTTPException(status_code=422, detail="Zeek records must be JSON connection records with ts, uid, endpoints, and proto")

    alerts = [r for r in suricata if r.get("event_type") == "alert"]
    evidence = []
    correlated = []
    for index, alert in enumerate(alerts, 1):
        signature = alert.get("alert", {})
        evidence.append({"id": f"suricata-alert-{index}", "source": "suricata.alert",
                         "summary": signature.get("signature", "Suricata alert"), "record": alert})
        try:
            ts = datetime.fromisoformat(alert["timestamp"]).timestamp()
            if alert.get("src_port") is None or alert.get("dest_port") is None:
                raise ValueError("Alert has no transport ports")
            matches = [z for z in zeek if z.get("id.orig_h") == alert.get("src_ip")
                       and z.get("id.resp_h") == alert.get("dest_ip")
                       and z.get("id.orig_p") == alert.get("src_port")
                       and z.get("id.resp_p") == alert.get("dest_port")
                       and str(z.get("proto", "")).lower() == str(alert.get("proto", "")).lower()
                       and abs(float(z["ts"]) - ts) <= 0.001]
        except (KeyError, TypeError, ValueError):
            matches = []
        correlated.append({"alert_id": f"suricata-alert-{index}", "matching_connections": len(matches),
                           "zeek_ids": [z["uid"] for z in matches]})
    for index, flow in enumerate((r for r in suricata if r.get("event_type") == "flow"), 1):
        evidence.append({"id": f"suricata-flow-{index}", "source": "suricata.flow",
                         "summary": (f"{flow.get('src_ip', '?')} → {flow.get('dest_ip', '?')} "
                                     f"({flow.get('proto', '?')}); originator packets: "
                                     f"{flow.get('flow', {}).get('pkts_toserver', 'unknown')}; responder packets: "
                                     f"{flow.get('flow', {}).get('pkts_toclient', 'unknown')}"),
                         "record": flow})
    for connection in zeek:
        evidence.append({"id": str(connection["uid"]), "source": "zeek.conn",
                         "summary": (f"{connection.get('id.orig_h')} → {connection.get('id.resp_h')} "
                                     f"({connection.get('proto')}); state: {connection.get('conn_state', 'unknown')}; "
                                     f"originator packets: {connection.get('orig_pkts', 'unknown')}; "
                                     f"responder packets: {connection.get('resp_pkts', 'unknown')}"),
                         "record": connection})

    submission_id = str(uuid4())
    investigation = {
        "event_id": f"IMPORT-{submission_id}", "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": submission.name, "suricata_alert_count": len(alerts), "zeek_connection_count": len(zeek),
        "correlations": correlated, "evidence": evidence,
        "machine_learning": {"status": "not_assessed", "reason": "Compatible flow features have not been extracted."},
        "decision": {"classification": "suspicious" if alerts else "unclassified",
                     "reasons": ["Imported logs require analyst review."],
                     "review_required": True, "route": "analyst_review", "firewall_change_permitted": False},
        "llm_validation": {"status": "not_run"}, "ai_analysis": None,
        "limitations": ["Direct log intake does not run the n8n workflow, Ollama or the ML model.",
                        "A zero-alert result does not establish that traffic is benign."]
    }
    if alerts:
        first = alerts[0]
        investigation["suricata"] = {
            "signature_id": first.get("alert", {}).get("signature_id"),
            "signature": first.get("alert", {}).get("signature"),
            "source_ip": first.get("src_ip"), "destination_ip": first.get("dest_ip")
        }
    investigation["correlation"] = {"verified": any(x["matching_connections"] == 1 for x in correlated)}
    return investigation


@app.post("/investigations/import")
def import_investigation(submission: EvidenceSubmission):
    return save_report(prepare_import(submission))


@app.post("/investigations/run")
def run_investigation(submission: EvidenceSubmission):
    investigation = prepare_import(submission)
    investigation["limitations"] = [
        "The ML model was not run because compatible flow features were not extracted.",
        "A zero-alert result does not establish that traffic is benign."
    ]
    return run_n8n_investigation(investigation)


def run_n8n_investigation(investigation):
    import urllib.error
    import urllib.request

    url = os.environ.get("N8N_INTAKE_URL", "http://127.0.0.1:5678/webhook/security-investigation-combined")
    token_file = Path(os.environ.get("N8N_INTAKE_TOKEN_FILE", Path(__file__).parent / ".intake-token"))
    try:
        token = token_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise HTTPException(status_code=503, detail="The n8n intake token is not configured.") from exc
    if not token:
        raise HTTPException(status_code=503, detail="The n8n intake token is empty.")
    request = urllib.request.Request(url, data=json.dumps(investigation).encode("utf-8"),
                                     headers={"Content-Type": "application/json", "X-Intake-Token": token}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            result = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="The n8n investigation failed or timed out. A report may already have been saved; check the dashboard before retrying.") from exc
    if not isinstance(result, dict) or result.get("status") != "saved" or not result.get("report_id"):
        raise HTTPException(status_code=502, detail="n8n did not return a saved report confirmation.")
    return result


class PcapSubmission(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    capture_base64: str = Field(min_length=1, max_length=35_000_000)


@app.post("/investigations/pcap")
def run_pcap_investigation(submission: PcapSubmission):
    import base64
    import binascii
    import hashlib
    from pcap_processing import ProcessingError, process_capture

    try:
        capture = base64.b64decode(submission.capture_base64, validate=True)
        suricata_log, zeek_log, assessment = process_capture(capture, model)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Invalid base64 capture.") from exc
    except ProcessingError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    evidence_input = EvidenceSubmission.model_construct(name=submission.name,
                                                         suricata_log=suricata_log,
                                                         zeek_log=zeek_log)
    investigation = prepare_import(evidence_input, allow_empty_zeek=True)
    investigation["machine_learning"] = assessment
    investigation["analysis_provenance"] = {
        "input_type": "pcap", "suricata_completed": True, "zeek_completed": True,
        "suricata_rule_scope": "three project lab rules"
    }
    capture_dir = reports_directory / "captures"
    capture_dir.mkdir(parents=True, exist_ok=True)
    capture_name = f"{investigation['event_id']}.pcap"
    try:
        with (capture_dir / capture_name).open("xb") as file:
            file.write(capture)
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Could not save the original capture.") from exc
    investigation["capture"] = {"filename": capture_name, "relative_path": f"captures/{capture_name}",
                                "sha256": hashlib.sha256(capture).hexdigest(), "size_bytes": len(capture)}
    investigation["limitations"] = [
        "Experimental ML features require validation against CICFlowMeter and do not affect the policy.",
        "Suricata uses the included lab rules, which cover only a limited set of patterns.",
        "A zero-alert result does not establish that traffic is benign."
    ]
    return run_n8n_investigation(investigation)

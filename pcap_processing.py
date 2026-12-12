"""Offline PCAP processing for the local investigation API."""

import os
import statistics
import subprocess
import tempfile
import uuid
from pathlib import Path

import pandas as pd


PROJECT = Path(__file__).resolve().parent
VM_NAME = os.environ.get("SURICATA_LIMA_VM", "suricata-ids")
MAX_CAPTURE_BYTES = 25 * 1024 * 1024


class ProcessingError(Exception):
    pass


def run_command(args, cwd=None, timeout=180):
    try:
        return subprocess.run(args, cwd=cwd, check=True, capture_output=True,
                              text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise ProcessingError(f"Required tool is unavailable: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ProcessingError(f"Processing timed out: {args[0]}") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()[-700:]
        raise ProcessingError(f"{args[0]} failed: {detail}") from exc


def assess_tcp_flows(capture, model):
    """Generate experimental model scores from TShark TCP streams.

    These features approximate CICFlowMeter definitions and are not used by
    the decision policy until independently validated against CICFlowMeter.
    """
    result = run_command([
        "tshark", "-r", str(capture), "-Y", "tcp && ip", "-T", "fields",
        "-e", "tcp.stream", "-e", "frame.time_epoch", "-e", "ip.src",
        "-e", "ip.dst", "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "tcp.len"
    ])
    streams = {}
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 7 or not all(fields):
            continue
        stream, ts, src, dst, sport, dport, length = fields
        try:
            packet = (float(ts), src, dst, int(sport), int(dport), int(length))
        except ValueError:
            continue
        streams.setdefault(stream, []).append(packet)

    rows = []
    for stream, packets in list(streams.items())[:100]:
        origin = (packets[0][1], packets[0][3])
        lengths = [packet[5] for packet in packets]
        features = {
            "Flow Duration": round((max(p[0] for p in packets) - min(p[0] for p in packets)) * 1_000_000),
            "Total Fwd Packets": sum((p[1], p[3]) == origin for p in packets),
            "Total Backward Packets": sum((p[1], p[3]) != origin for p in packets),
            "Packet Length Mean": statistics.mean(lengths),
            "Packet Length Std": statistics.stdev(lengths) if len(lengths) > 1 else 0.0,
        }
        prediction_frame = pd.DataFrame([features])
        score = float(model.predict_proba(prediction_frame)[0][list(model.classes_).index(1)])
        rows.append({"tcp_stream": stream, "source_ip": packets[0][1], "source_port": packets[0][3],
                     "destination_ip": packets[0][2], "destination_port": packets[0][4],
                     "prediction": int(model.predict(prediction_frame)[0]),
                     "positive_class_score": round(score, 4), "features": features})
    return {
        "model": "Random Forest", "status": "experimental" if rows else "not_assessed",
        "eligible_for_decision": False, "flows_observed": len(streams),
        "flows_scored": len(rows), "flows": rows,
        "reason": "TShark-derived flow features are approximate and have not been validated against CICFlowMeter. Scores are excluded from policy decisions.",
    }


def process_capture(raw, model):
    if not raw or len(raw) > MAX_CAPTURE_BYTES:
        raise ProcessingError("Capture must be non-empty and no larger than 25 MiB.")
    vm_dir = f"/tmp/security-investigation-{uuid.uuid4().hex}"
    with tempfile.TemporaryDirectory(prefix="security-pcap-") as temp:
        work = Path(temp)
        capture = work / "capture.pcap"
        capture.write_bytes(raw)
        probe = run_command(["tshark", "-r", str(capture), "-c", "1", "-T", "fields", "-e", "frame.number"])
        if not probe.stdout.strip():
            raise ProcessingError("The capture contains no readable packets.")
        try:
            run_command(["limactl", "shell", VM_NAME, "--", "mkdir", "-p", vm_dir])
            run_command(["limactl", "copy", str(capture), f"{VM_NAME}:{vm_dir}/capture.pcap"])
            run_command(["limactl", "copy", str(PROJECT / "lab.rules"), f"{VM_NAME}:{vm_dir}/lab.rules"])
            run_command(["limactl", "shell", VM_NAME, "--", "suricata", "-c", "/etc/suricata/suricata.yaml",
                         "--set", "app-layer.protocols.dnp3.enabled=yes", "--set", "unix-command.enabled=no",
                         "-S", f"{vm_dir}/lab.rules", "-r", f"{vm_dir}/capture.pcap", "-l", vm_dir, "-k", "none"])
            run_command(["limactl", "copy", f"{VM_NAME}:{vm_dir}/eve.json", str(work / "suricata.json")])
        finally:
            try:
                subprocess.run(["limactl", "shell", VM_NAME, "--", "rm", "-rf", vm_dir],
                               capture_output=True, timeout=30, check=False)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass

        run_command(["zeek", "-C", "-r", str(capture), "LogAscii::use_json=T"], cwd=work)
        zeek_file = work / "conn.log"
        suricata_text = (work / "suricata.json").read_text(encoding="utf-8")
        zeek_text = zeek_file.read_text(encoding="utf-8") if zeek_file.exists() else ""
        ml = assess_tcp_flows(capture, model)
        return suricata_text, zeek_text, ml

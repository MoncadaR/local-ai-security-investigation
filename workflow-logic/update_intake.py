"""Update the portable intake workflow from its readable policy source."""
import copy
import json
from pathlib import Path

root = Path(__file__).resolve().parent.parent
path = root / "workflow-intake.json"
workflow = json.loads(path.read_text())
nodes = {node["name"]: node for node in workflow["nodes"]}
nodes["Apply Decision Policy"]["parameters"]["jsCode"] = (root / "workflow-logic" / "intake-policy.js").read_text()

request = nodes["Get Ollama Recommendation"]["parameters"]["jsonBody"]
request = request.replace(': ["monitor", "analyst_review"]', ': ["monitor"]')
request = request.replace(
    '6. If the ML score is null, explain that no\n   model prediction was made.',
    '6. Use machine_learning_summary as the authoritative ML result. Experimental scores are generated but excluded from policy. If status is not_assessed, no prediction was generated.'
)
request = request.replace('2. Explain the Suricata detection.', '2. Describe the Suricata alert count accurately, including zero alerts.')
request = request.replace('3. Interpret Zeek S0 as a connection attempt\n   with no observed reply.', '3. Describe only the Zeek states and packet counts supplied. Do not infer a lack of response when response packets are present.')
request = request.replace('5. Explain the packet capture measurements.', '5. Describe capture measurements only when supplied.')
if 'machine_learning_summary:$json.machine_learning_summary' not in request:
    request = request.replace('machine_learning:{status:', 'machine_learning_summary:$json.machine_learning_summary, machine_learning:{status:')
nodes["Get Ollama Recommendation"]["parameters"]["jsonBody"] = request

validator = nodes["Validate Recommendation"]["parameters"]["jsCode"]
check = '''
  if (advice && typeof advice === "object" && !Array.isArray(advice)) {
    // Preserve the raw response in the audit record and publish a deterministic ML explanation.
    const otherText = JSON.stringify({...advice, machine_learning_interpretation: ""});
    const ml = event.machine_learning || {};
    if (ml.status === "experimental" && Number(ml.flows_scored) > 0 &&
        /(?:\\b(?:ml|machine learning|model)(?:'s)? (?:score|scores|prediction|predictions)(?: is| are| was| were)? (?:unavailable|not available|not provided|missing)\\b|\\b(?:no|without) (?:ml |machine learning |model )?(?:scores?|predictions?) (?:were |was |are |is )?(?:generated|made|available|provided)\\b)/i.test(otherText)) {
      errors.push("AI text incorrectly states that experimental ML scores are unavailable");
    }
    const connections = (event.evidence || []).filter(e => e.source === "zeek.conn" && e.record).map(e => e.record);
    const stateKnown = connections.length > 0 && connections.every(c => typeof c.conn_state === "string");
    const responsesObserved = connections.length > 0 && connections.every(c => Number(c.resp_pkts) > 0);
    if (stateKnown && connections.every(c => c.conn_state !== "S0") && /\\b(?:zeek\\s+)?s0\\b/i.test(otherText)) {
      errors.push("AI text cites a Zeek S0 state absent from the recorded connections");
    }
    if (/\\bopen host tracking\\b/i.test(otherText)) {
      errors.push("AI text gives an unsupported explanation of a Zeek connection state");
    }
    if (responsesObserved && /\\b(?:no observed repl(?:y|ies)|no (?:observed )?(?:reply|response)|absence of (?:a )?(?:reply|response))\\b/i.test(otherText)) {
      errors.push("AI text claims no response despite recorded responder packets");
    }
    const flowCounts = connections.map(c => Number(c.orig_pkts) + Number(c.resp_pkts));
    if (flowCounts.length && flowCounts.every(n => Number.isFinite(n) && n > 1) && /\\b(?:a )?single (?:icmp |tcp |udp )?packet\\b/i.test(otherText)) {
      errors.push("AI text describes a single packet despite larger recorded packet counts");
    }
    if (event.decision.classification === "no_detection_observed") {
      advice.incident_summary = "No Suricata alerts were recorded in this capture, and the recorded flow evidence correlated with Zeek. The lab rules have limited coverage, and no alert does not establish that the traffic is benign.";
    }
    advice.machine_learning_interpretation = event.machine_learning_summary;
  }
'''
start = validator.find('  if (advice && typeof advice === "object" && !Array.isArray(advice)) {\n    // Preserve the raw response')
end = validator.find('  const accepted = errors.length === 0;', start) if start >= 0 else -1
if start >= 0 and end >= 0:
    validator = validator[:start] + check + '\n' + validator[end:]
else:
    validator = validator.replace('  const accepted = errors.length === 0;', check + '\n  const accepted = errors.length === 0;')
if 'summary_origin:' not in validator:
    validator = validator.replace('        model: response.model,', '        model: response.model,\n        summary_origin: event.decision.classification === "no_detection_observed" ? "policy" : "model",')
nodes["Validate Recommendation"]["parameters"]["jsCode"] = validator

if "Review Required?" not in nodes:
    source = json.loads((root / "workflow.json").read_text())
    condition = copy.deepcopy(next(node for node in source["nodes"] if node["name"] == "If"))
    condition["id"] = "intake-review-condition"
    condition["name"] = "Review Required?"
    condition["position"] = [1300, 0]
    condition["parameters"]["conditions"]["conditions"][0]["leftValue"] = '={{ $("Validate Recommendation").first().json.decision.review_required }}'
    workflow["nodes"].append(condition)

nodes["Return Save Receipt"]["parameters"]["jsCode"] = '''const receipt = $("Save Investigation Report").first().json;
const review = $("Validate Recommendation").first().json.decision.review_required;
return [{json:{...receipt, review_queue_status:review ? "pending" : "not_required"}}];'''
def edge(name):
    return {"node": name, "type": "main", "index": 0}
workflow["connections"]["Save Investigation Report"] = {"main": [[edge("Review Required?")]]}
workflow["connections"]["Review Required?"] = {"main": [[edge("Prepare Review Queue")], [edge("Return Save Receipt")]]}
workflow["connections"]["Insert Review Queue"] = {"main": [[edge("Return Save Receipt")]]}
path.write_text(json.dumps(workflow, indent=2) + "\n")

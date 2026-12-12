const protectedIps = new Set(["192.168.1.200"]);

return $input.all().map((item, index) => {
  const event = item.json;
  const evidence = Array.isArray(event.evidence) ? event.evidence : [];
  const alerts = evidence.filter(entry => entry.source === "suricata.alert");
  const flows = evidence.filter(entry => entry.source === "suricata.flow" && entry.record);
  const connections = evidence.filter(entry => entry.source === "zeek.conn" && entry.record);
  const ml = event.machine_learning || {};
  const provenance = event.analysis_provenance || {};

  const protectedEndpoint = evidence.some(({ record }) => record && [
    record.src_ip, record.dest_ip, record["id.orig_h"], record["id.resp_h"]
  ].some(ip => protectedIps.has(ip)));

  // Only uniquely correlated, direction-consistent flow records support a no-detection result.
  const matchedFlows = flows.filter(({ record: flow }) => {
    const timestamp = Date.parse(flow.timestamp);
    if (!Number.isFinite(timestamp)) return false;
    const matches = connections.filter(({ record: conn }) =>
      conn["id.orig_h"] === flow.src_ip && conn["id.resp_h"] === flow.dest_ip &&
      String(conn.proto || "").toLowerCase() === String(flow.proto || "").toLowerCase() &&
      Number.isFinite(Number(conn.ts)) && Math.abs(Number(conn.ts) * 1000 - timestamp) <= 1 &&
      (flow.src_port == null || (conn["id.orig_p"] === flow.src_port && conn["id.resp_p"] === flow.dest_port)) &&
      (flow.flow?.pkts_toserver == null || conn.orig_pkts === flow.flow.pkts_toserver) &&
      (flow.flow?.pkts_toclient == null || conn.resp_pkts === flow.flow.pkts_toclient)
    );
    return matches.length === 1;
  });

  const completePcap = provenance.input_type === "pcap" && provenance.suricata_completed === true &&
    provenance.zeek_completed === true && Number.isInteger(event.suricata_alert_count) &&
    event.suricata_alert_count === alerts.length && event.zeek_connection_count === connections.length;
  const conflictingML = ml.eligible_for_decision === true &&
    Number.isFinite(ml.anomaly_score) && ml.anomaly_score >= 0.8;
  const noDetection = completePcap && alerts.length === 0 && flows.length > 0 &&
    matchedFlows.length === flows.length && connections.length > 0 && !protectedEndpoint && !conflictingML;

  const classification = noDetection ? "no_detection_observed" : "suspicious";
  const reasons = [];
  if (alerts.length) reasons.push(`${alerts.length} Suricata alert(s) recorded.`);
  if (noDetection) {
    reasons.push("No Suricata alerts were recorded and the observed flow evidence correlated with Zeek.");
    reasons.push("The lab rules have limited coverage; absence of an alert does not establish benign activity.");
  } else if (!alerts.length) {
    reasons.push("Evidence is incomplete, conflicting, or insufficient for a no-detection result.");
  }
  if (protectedEndpoint) reasons.push("Protected endpoint identified.");
  if (conflictingML) reasons.push("An eligible ML score conflicts with a no-detection outcome.");
  if (ml.status === "experimental" && ml.flows_scored > 0) {
    reasons.push("Experimental ML scores were generated and excluded from the policy.");
  } else if (ml.status === "not_assessed") {
    reasons.push("ML was not assessed for this traffic.");
  }

  const prioritized = [...alerts, ...matchedFlows, ...connections, ...evidence];
  const evidenceIds = [...new Set(prioritized.map(entry => entry.id)
    .filter(id => typeof id === "string" && id.trim()))].slice(0, 20);
  const reviewRequired = !noDetection || evidenceIds.length < 2;
  const machineLearningSummary = ml.status === "experimental" && Number(ml.flows_scored) > 0
    ? `The model generated experimental scores for ${ml.flows_scored} of ${ml.flows_observed} observed TCP flows. These scores are excluded from the policy because the TShark-derived features have not been validated against CICFlowMeter.`
    : ml.status === "not_assessed"
      ? "The model did not produce a prediction for this capture. The available traffic was not assessed by the TCP-flow model."
      : "No eligible ML score was used in this decision. Review the recorded assessment for details.";

  return {json: {...event, machine_learning_summary: machineLearningSummary, decision: {
    classification, reasons, supporting_evidence_ids: evidenceIds,
    protected_endpoint: protectedEndpoint, ml_used_in_decision: false,
    review_required: reviewRequired,
    route: reviewRequired ? "analyst_review" : "record_only",
    firewall_change_permitted: false
  }}, pairedItem: {item: index}};
});

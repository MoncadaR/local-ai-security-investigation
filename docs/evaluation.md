# Test evaluation

## SYN-burst investigation

The fixture contains 200 SYN packets over 0.199 seconds from 192.0.2.10 to 198.51.100.5 port 443, with 200 source ports. Suricata rule 1000103 alerted. Packet 180 matches Zeek connection `CvDICI1kfupNRomlOb` by endpoints, ports, protocol and timestamp. The Zeek record has one originator packet and zero responder packets. The policy classified the investigation as suspicious and required review. The capture does not establish service disruption or malicious intent.

The ML compatibility check withheld a score because the checked CIC source dataset had no one-forward, zero-backward packet flow. This is a packet-count coverage check. Compatible feature extraction and further model validation remain necessary.

## Benign and policy tests

The benign ICMP capture yielded zero Suricata alerts and one correlated Zeek connection. Each tool reported 75 packets in each direction. The expected lab result was benign. The earlier policy returned suspicious and required review, a false positive relative to that expectation. After the policy update, the same PCAP was recorded as `no_detection_observed` and `record_only`, with no review-table entry. This means the configured lab rules produced no detection and the flow evidence matched; it does not establish that the traffic is benign. Missing or conflicting evidence, a protected IP, an alert, or invalid AI output continues to require review.

The updated SYN-burst run remained suspicious and created a pending review entry. The model generated experimental scores for 100 of 200 TCP streams. The report's deterministic ML summary identifies those scores as experimental and excluded from the decision policy. Feature compatibility has not been validated.

A synthetic test changed the flow destination to the protected address 192.168.1.200. The policy identified the endpoint and required review. Zeek evidence was unchanged, so this test covers the address check only.

An initial Qwen response was rejected for an unsupported recommendation and an excluded evidence ID. A schema-constrained response was accepted. Validation checks format, permitted actions and IDs. A person must verify factual claims. The review record was observed with status pending. No firewall changes are permitted by the decision record.

## Three held-out ML findings

The selected CIC-IDS2017 rows are separate from the SYN capture. Dataset labels are used as test expectations.

| Event | Label | Prediction | Score | Result |
|---|---|---|---:|---|
| CIC-104980 | DDoS | DDoS | 1.0000 | True positive |
| CIC-164691 | benign | DDoS | 0.8865 | False positive |
| CIC-129776 | benign | benign | 0.0001 | True negative |

The false-positive flow had three forward and zero backward packets. The true-positive flow had five forward and zero backward packets. Both recorded a mean packet length of 6 and standard deviation of 0. The supplied features do not establish the cause of the false positive. Original traffic and surrounding activity would help further investigation.

For these selected cases, precision is 50%, recall 100%, F1 66.67% and false-positive rate 50%. They are not representative of general model performance. The notebook reports 41,922 held-out rows, TN 16,427, FP 4, FN 26 and TP 25,465, with precision 99.98%, recall 99.90%, F1 99.94% and false-positive rate 0.02%. Performance on independent environments and future traffic remains unverified.

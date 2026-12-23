# System architecture

```mermaid
flowchart LR
    U[Dashboard: authorized PCAP] --> A[FastAPI application]
    A --> S[Suricata in Lima VM]
    A --> Z[Zeek connection records]
    A --> T[TShark TCP flow features]
    T --> RF[Random Forest: experimental scores]
    S --> E[Prepare and correlate evidence]
    Z --> E
    RF --> E
    E --> W[n8n dashboard webhook]
    W --> P[Decision policy]
    P --> Q[Qwen 2.5 3B via local Ollama]
    Q --> V[Validate response]
    V --> R[Save investigation JSON]
    R --> IF{Review required?}
    IF -- yes --> H[Insert pending review row]
    IF -- no --> N[Return saved result]
    R --> UI[Dashboard report and source records]
```

The application processes the uploaded capture using Suricata, Zeek and TShark before sending prepared evidence to n8n. Suricata runs in the Lima VM; Zeek, TShark and the API run on the Mac. The original capture and report are retained locally. The dashboard path calls n8n through an authenticated webhook, but the API itself does not provide general authentication and is intended for a trusted local environment.

The model scores up to 100 TCP flows using approximate features that have not been validated against CICFlowMeter; the policy excludes these scores. Qwen's original response is retained as unverified audit material. New report narratives are generated from recorded evidence and policy. The review table holds pending entries; it is not an approval interface and the workflow does not change firewall rules.

The Manual trigger runs separate fixed-example ML and policy tests. Earlier fixed-endpoint and duplicate-check nodes are disconnected. The dashboard path creates a new event ID for each upload and does not deduplicate review rows. See [setup](setup.md) for installation limitations and [evaluation](evaluation.md) for test results.

# System architecture

```mermaid
flowchart TD
    M([Manual trigger]) --> I[Security evidence]
    M --> F[CIC held-out flows]
    M --> B[Benign ICMP evidence]
    I --> C[Correlate Suricata alert and Zeek connection]
    C --> T[TShark capture measurements]
    T --> K[ML compatibility assessment]
    K --> P[Decision policy]
    P --> O[Ollama Qwen analysis]
    O --> V[Validate JSON, action and evidence IDs]
    V --> R[Save investigation JSON]
    V --> IF{Review required?}
    IF -- yes --> H[Prepare pending review]
    H --> X{Event already in table?}
    X -- no --> DB[Insert review row]
    X -- yes --> N[Suppress duplicate insertion]
    F --> RF[Random Forest prediction]
    RF --> EV[Compare prediction with labels]
    EV --> Q[Qwen review]
    Q --> OUT[Prepare evaluation output]
    B --> BC[Correlate ICMP flow]
    BC --> BP[Test decision policy]
    BP --> BS[Save benign test report]
    BC --> SP[Synthetic protected-IP test]
```

Suricata and Zeek records are generated before execution. The ML evaluation uses independent CIC-IDS2017 records. The matched SYN connection has no model prediction, and the system records that limitation. The review table retains pending records. The saved report and review queue are separate outputs.

The API serves `/health`, `/predict`, `/investigate`, `/traffic-analysis`, `/ml-assessment`, `/investigate-benign` and `/save-report`. The traffic analysis endpoint invokes TShark and expects the project folder as the working directory.

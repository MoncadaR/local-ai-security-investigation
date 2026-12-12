# Build a Network Intrusion Detection System

Suricata 7.0.3 processed four saved packet captures inside a dedicated Ubuntu
24.04 ARM64 Lima VM on an Apple silicon Mac. The guest used Lima's user-mode
network and had no host directories mounted. The Suricata service was disabled
and the lab ran in offline PCAP mode. The lab rules produce alerts.

## Detection results

| Fixture | Published test activity | Observed result | Source → destination | EVE reference |
|---|---|---|---|---|
| Benign ping | Routine ICMP echo traffic | 0 alerts | 192.168.1.6 ↔ 192.168.1.13 | `results/benign-ping/eve.json` |
| FTP bounce | A normal FTP connection and an FTP bounce attempt | 1 alert, SID 1000101, severity 2 | 1.1.1.2 → 2.2.2.1 | `results/ftp-bounce/eve.json`, line 9 |
| DNP3 request flood | 33 DNP3 requests in a short burst | 1 alert, SID 1000102, severity 2 | 192.168.1.100 → 192.168.1.200 | `results/dnp3-flood/eve.json`, line 1 |
| TCP SYN burst | A burst of SYN packets | 1 alert, SID 1000103, severity 2 | 192.0.2.10 → 198.51.100.5 | `results/tcp-syn-burst/eve.json`, line 1 |

The FTP alert matched only the published attack connection (source port 58316).
The ordinary connection (source port 33112) produced no alert. Wireshark's
TShark read 150 packets in the ping fixture, 34 in FTP, 40 in DNP3, and 200 in
the TCP fixture. All 200 TCP fixture packets were SYN-only and destined for TCP
443. Severity 2 is the signature's configured priority in EVE.

The initial native DNP3 decoder-event rule produced no alert on the stock
Ubuntu Suricata version. The final lab rule detects a threshold of 30 DNP3
function-3 requests from the same source within a second. The TCP rule uses
a threshold of 100 SYNs to port 443 per source in a second. These thresholds
are calibrated to these verification fixtures. An alert identifies a
signature match and does not establish impact or successful exploitation.
Zero alerts on the benign capture is one control outcome.

## Reproduce

Install Suricata and Python 3 inside a dedicated Ubuntu ARM64 guest. Run the
script from a writable copy of this folder in the guest.

```sh
sudo apt-get update
sudo apt-get install -y suricata python3
sudo systemctl disable --now suricata
sh run-lab.sh
```

The script validates the rules first and writes each run to a fresh results
directory. The archived base configuration is in `results/suricata.yaml`.
The script records the effective overrides: enable the DNP3 parser, disable the
command socket, load only `lab.rules`, and disable checksum validation for these
offline fixtures. Full EVE records and line-indexed CSV alert extracts are
included. Check fixture integrity on macOS with
`LC_ALL=C shasum -a 256 -c capture-sha256.txt`.

## Capture provenance

No instructor captures were provided. This lab substitutes public OISF
verification fixtures pinned to commit
[`fe111722`](https://github.com/OISF/suricata-verify/tree/fe111722fa66b3f99c42019a7f0a457d6ad592f3).
The expected activity comes from the fixture paths and their upstream test
descriptions. Local signature IDs and observed results are from this run.

| Local file | Upstream fixture |
|---|---|
| `captures/benign-ping.pcap` | `tests/detect-itype-prefilter/icmpv4-ping.pcap` |
| `captures/ftp-bounce.pcap` | `tests/ftp/ftp-bounce/test.pcap` |
| `captures/dnp3-flood.pcap` | `tests/dnp3/dnp3-flood/input.pcap` |
| `captures/tcp-syn-burst.pcap` | `tests/firewall/tcp-session-syn-flood-drop-precedence/input.pcap` |

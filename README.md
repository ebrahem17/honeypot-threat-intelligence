# Honeypot Threat Intelligence

A Cowrie SSH/Telnet honeypot that collects attack attempts, turns them into features, classifies them with
machine learning, and shows everything on a live dashboard. Events the system is not confident about are
not forced into a label: they go to an "unknown" category for manual review.

Final-year team project, B.Sc. Computer Science, Netanya Academic College. Completed and presented in
December 2026.

## What it does

- Runs a [Cowrie](https://github.com/cowrie/cowrie) honeypot and reads its JSON log in real time.
- Groups events by source IP into 10-second windows and computes features for four detectors:
  brute force, DDoS, port scanning and suspicious IP / malware activity.
- Labels each window with simple, visible rules, and trains models on those labels.
- Classifies new windows as they arrive, without retraining on every event.
- Sends low-confidence or unfamiliar windows to an "unknown" queue that an analyst can label from the
  dashboard. Labelled patterns are used in the next training run.
- Enriches public IP addresses with threat-intelligence data (AbuseIPDB, plus optional VirusTotal,
  IPQualityScore, GeoIP and the Tor exit list).
- Maps attacker commands to MITRE ATT&CK techniques and builds an attacker profile with a risk score.
- Explains each decision on the dashboard ("why?"): which rule fired, which features drove the model,
  and how far the window is from known clusters.

## Architecture

```
 Traffic (overnight_diverse_run.py, demo_attacks.py, ssh, nmap, hydra)
        |
        v
 Cowrie (SSH on 2222, Telnet on 2223)  -->  cowrie.json
        |
        v
 auto_retrain.py, every 20 seconds:
   - reads only new log lines (handles Cowrie's nightly log rotation)
   - groups events into (IP, 10-second window)
   - 4 detectors compute features and a rule-based label
   - fast path: known pattern + rule confirms it  -> label from the pattern library
   - slow path: RandomForest + distance from KMeans clusters -> label or "unknown"
   - writes the 4 CSV datasets and data/unknown_events.csv
   - full retrain in the background (ml_classifier.py) every 30 minutes,
     after 2,000 new rows, or after manual labelling
        |
        v
 dashboard_api.py (FastAPI, bound to 127.0.0.1:8000) + templates/dashboard.html
```

## How a window is classified

1. **Fast path.** If the exact same feature pattern was seen in training with a consistent label, and the
   rule on the current window gives the same label, the label comes from a lookup table. No model runs.
2. **Slow path.** Everything else goes through a RandomForest classifier and a cluster-distance check:
   - If the rule detects an attack, that is the label. The window goes to "unknown" only if the model
     names a different attack type.
   - If the rule detects nothing, the model decides. Confidence below 0.6, or a window far from every
     known cluster (95th percentile of training distances), goes to "unknown".
3. **Re-review.** After every new model, `unknown_review.py` re-checks the unknown log. Patterns the new
   model now recognises are resolved and recorded in `data/corrections.csv`.

## Attack categories

| Category | Labelling rule (per 10-second window) |
|---|---|
| Brute force | 4 or more login attempts (failed or successful). Slow variant: 10+ dictionary passwords in the last hour |
| DDoS | Connection flood: 16+ connections, more than 15 per second, with almost no login attempts |
| Port scan | 3+ connections without any login attempt, below flood rate (4+ distinct ports when packet capture is available). Slow variant over the last hour |
| Suspicious IP / malware | Privilege escalation, file download, known hash, or a blacklisted address |

The columns a rule is computed from are excluded from model training, so the model does not simply
relearn the rule.

## Main files

| File | Purpose |
|---|---|
| `start_all.sh` | Starts and stops Cowrie, the classifier loop and the dashboard (`status`, `stop`, `stop-all`, `restart`) |
| `auto_retrain.py` | Main loop: log tailing, windowing, real-time scoring, background retraining |
| `attack_parser.py` | Brute-force features and rule |
| `feature_extractor.py` | DDoS, port-scan and suspicious-IP features and rules |
| `ml_classifier.py` | Training: KMeans and DBSCAN, RandomForest, cluster-distance model, IsolationForest |
| `live_scorer.py` | Decision for a single window (fast path, then slow path) |
| `unknown_review.py` | Re-checks the unknown log after each new model |
| `evaluate.py` | Experiments: ground truth, unseen attack type, thresholds, class weights |
| `explain.py` | Per-decision explanations for the dashboard |
| `enrichment.py` | AbuseIPDB / VirusTotal / IPQualityScore / GeoIP / Tor lookups with a local cache |
| `ip_profile.py` | Attacker profile and risk score |
| `mitre_mapping.py` | Command and behaviour mapping to MITRE ATT&CK |
| `replay_external.py` | Runs public Cowrie logs through the same detectors, without training on them |
| `label_sample.py` | Exports a sample of real-log windows for manual labelling and scores the system against it |
| `rebuild_dataset.py` | Rebuilds the 4 CSV datasets from all Cowrie logs |
| `overnight_diverse_run.py` | Long lab run: paired source IPs per attack type, ~15% normal traffic, ground truth recorded |
| `demo_attacks.py` | Short scripted demo, one attack type at a time |
| `packet_capture.py` | Optional packet capture (Scapy) for port and TCP-flag features |
| `cowrie_clock.py` | Single project clock, safe across daylight-saving changes |

## Setup

Requirements: Linux or WSL, Python 3, and Cowrie installed under a `cowrie` user
(see [docs/01_הקמת_honeypot.md](docs/01_הקמת_honeypot.md), in Hebrew).

```bash
pip install -r requirements.txt
cp .env.example .env        # add API keys; .env is not committed
bash start_all.sh           # starts everything and opens the dashboard
```

To train manually: `python3 ml_classifier.py`. To run the experiments: `python3 evaluate.py`.

## Data and results

The dataset was collected in a lab: Cowrie ran on a local machine and attack and normal traffic was
generated by scripts (Nmap, Hydra, Paramiko) from local addresses. Automated runs grew it to more than
14,800 logged events across the four categories.

Evaluation was designed to avoid inflated numbers:

- Most rows are exact duplicates of other rows, so a random split mostly measures memory. The main metric
  splits by pattern (`GroupShuffleSplit`), so a pattern never appears in both training and test.
- About 90% of rows are normal traffic, so accuracy alone is misleading. The dashboard reports macro F1
  and balanced accuracy next to a majority-class baseline.
- Detection is also measured against ground truth: what was actually run during the overnight lab runs.
- An unseen-attack experiment trains without one attack type and checks whether it reaches "unknown".
  With malware hidden from training, 95% of its windows reached "unknown" at the chosen distance threshold.
- Public Cowrie logs (CyberLab) were replayed through the same pipeline, without training on them, to see
  how the detectors behave on real internet traffic.

## Limitations

- Lab traffic comes from local addresses, so geo, blacklist and Tor features are constant in training data.
- Labels come from rules, not from human annotation. The ground-truth experiment mostly measures the rules,
  since the attacks were generated by our own tools.
- The fast path trusts the rule: a pattern known as normal is not sent to the model.
- Under WSL1 there is no packet capture, so packet-level features are zero.
- The "unknown" decision relies mainly on cluster distance. RandomForest confidence alone rarely flags a
  new attack type.

## Security notes

- The dashboard listens on 127.0.0.1 only, because it shows attacker credentials and allows labelling.
- Attacker-supplied text is rendered as plain text, with direction-override characters removed.
- `.env`, datasets, models and logs are excluded from git.

A Hebrew version of this document is in [docs/README.he.md](docs/README.he.md).

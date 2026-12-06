# Project HIVE

[![Project HIVE CI](https://github.com/flaveh/project-hive/actions/workflows/expand-source.yml/badge.svg)](https://github.com/flaveh/project-hive/actions/workflows/expand-source.yml)

**A defensive honeypot telemetry and AI-assisted anomaly detection research project.**

Project HIVE connects T-Pot honeypot events to a Python data pipeline, an unsupervised Isolation Forest model, and Kibana dashboards. It is designed as both a technical portfolio project and a guided learning resource: employers can review the engineering work, while learners can run the offline example without deploying a honeypot.

![Project HIVE honeypot overview dashboard](docs/images/honeypot-overview.webp)

## TL;DR

1. Start with the [employer brief](docs/employer-brief.md) for the project goals, architecture, and historical experiment results.
2. Follow the [offline quickstart](docs/offline-quickstart.md) to generate sample events and run the Python pipeline without a T-Pot host.
3. Read the [Ubuntu Server T-Pot installation guide](docs/tpot-ubuntu-installation.md) only when you are ready to build an isolated, authorised honeypot lab.
4. Explore the [Kibana screenshots and dashboard guide](docs/screenshots.md) to see how the original project presented honeypot activity and AI findings.

> **Research prototype — not a production security product.** HIVE does not protect production networks, block traffic, or automatically respond to incidents. The screenshots and experiment values in this repository document a historical student project; they are not live telemetry or independently validated detection-performance claims.

## Table of contents

- [Disclaimer and safe use](#disclaimer-and-safe-use)
- [Technical concept](#technical-concept)
- [Screenshots](#screenshots)
- [How the pipeline works](#how-the-pipeline-works)
- [System requirements](#system-requirements)
- [Get started without T-Pot](#get-started-without-t-pot)
- [Install T-Pot on Ubuntu Server](#install-t-pot-on-ubuntu-server)
- [Historical experiment](#historical-experiment)
- [Repository contents](#repository-contents)
- [Security, privacy, and licensing](#security-privacy-and-licensing)
- [References and credits](#references-and-credits)

## Disclaimer and safe use

Honeypots are intentionally exposed systems. Run T-Pot only on a dedicated host or virtual machine in a network you own or are explicitly authorised to operate. Do not put personal, school, business, or production data on a honeypot. Keep management access restricted, plan outbound filtering and log retention, monitor cloud costs, and have a teardown plan.

For learning, use the **offline synthetic-data path** first. It requires no honeypot, cloud account, public IP address, Elasticsearch cluster, Kibana instance, or external reputation API key.

## Technical concept

HIVE is designed around three broad areas: honeypot telemetry, the analytics pipeline, and analyst-facing dashboards.

```mermaid
flowchart TD
    A["Untrusted internet activity"] --> B["T-Pot honeypot services"]
    B --> C["Elasticsearch / Logstash"]
    C --> D["Extract and normalise events"]
    D --> E["Build features per source IP / 5-minute window"]
    E --> F["Isolation Forest anomaly scoring"]
    F --> G["Severity and rule-based context labels"]
    G --> H["hive-ml-alerts index"]
    H --> I["Kibana AI detection dashboards"]
```

The original deployment design used a dedicated Azure containment boundary and restricted administration path. The diagram above is intentionally simplified: do not copy historical addresses, resource names, or firewall settings from a project report into a new environment. See [System architecture](docs/architecture.md) for the documented component flow and trust boundaries.

## Screenshots

The following images are selected from the team's Project HIVE technical documentation. They show the built honeypot overview and AI Intrusion Detection dashboard, plus the historical Azure cost view. They are documentation snapshots, not a live connection to the original VM.

### Honeypot overview

![Built HIVE dashboard — honeypot overview](docs/images/honeypot-overview.webp)

### AI Intrusion Detection

![Built HIVE dashboard — AI Intrusion Detection section](docs/images/ai-intrusion-detection.webp)

### Historical Azure cost view

![Azure Cost Management — October 2026](docs/images/azure-cost-management-oct-2026.webp)

See [docs/screenshots.md](docs/screenshots.md) for the figure captions, source-document references, and notes on which figures were not published.

## How the pipeline works

1. **Collect:** T-Pot runs containerised honeypot services and stores the resulting events.
2. **Normalise:** shared Python code maps different event formats into a common representation and filters invalid or unwanted records.
3. **Aggregate:** events are grouped by source IP and five-minute time window.
4. **Score:** a scikit-learn Isolation Forest identifies unusual feature combinations without requiring labelled attack examples for the initial model.
5. **Add context:** deterministic rules assign readable labels such as Brute Force, Port Scan, Web Attack, Exploit Attempt, or Post-Login Commands.
6. **Present:** when explicitly enabled, results are written to Elasticsearch and shown in Kibana alongside the original honeypot telemetry.

The documented model used five numerical features: `event_count`, `unique_ports`, `failed_logins`, `unique_usernames`, and `commands_count`. The attack-type label comes from separate evidence-based rules; it is not the Isolation Forest's prediction.

## System requirements

| Goal | Requirements |
|---|---|
| Learn the pipeline offline | Python 3.10 or newer; use the packages in `hive-ml/requirements.txt` |
| Run automated tests | Python 3.10 or newer; install offline requirements |
| Connect to an existing authorised HIVE/T-Pot lab | A compatible Elasticsearch endpoint, network access restricted to the lab, and the live dependencies in `hive-ml/requirements-live.txt` |
| Build a new T-Pot host | A clean, currently supported Ubuntu Server image; check the [upstream T-Pot requirements](https://github.com/telekom-security/tpotce#system-requirements) before allocating resources |

T-Pot's sizing and supported Linux distributions change over time. Follow its current upstream documentation for a new installation rather than treating the original student VM's configuration as a current recommendation.

## Get started without T-Pot

The offline walkthrough uses generated sample logs. It does not connect to Elasticsearch or make external reputation lookups.

```bash
# Create and activate a virtual environment (Linux / macOS)
python3 -m venv .venv
source .venv/bin/activate

# Install the offline dependencies
python -m pip install -r hive-ml/requirements.txt

# Generate synthetic T-Pot-style events
python hive-ml/make_sample_logs.py

# Continue with the full workflow in the quickstart guide
```

Follow [docs/offline-quickstart.md](docs/offline-quickstart.md) for the complete export, train, score, and review workflow. The scorer is read-only by default; writing alerts to Elasticsearch requires the explicit `--write` option. Optional AbuseIPDB enrichment is separately controlled.

To run the tests:

```bash
python -m unittest discover -s tests -v
python -m compileall -q hive-ml tests
```

## Install T-Pot on Ubuntu Server

The deployment guide in this repository is written for **Ubuntu Server and Bash**, not PowerShell.

- [Read the Ubuntu Server installation guide](docs/tpot-ubuntu-installation.md)
- [Read the authorised lab integration guide](docs/authorised-lab-integration.md)
- [Read the official T-Pot installation documentation](https://github.com/telekom-security/tpotce#installation)

Use a dedicated isolated lab host, restrict management access, plan network egress, and confirm the current upstream supported OS and sizing before installing. The original HIVE team deployment used Ubuntu Server 24.04 LTS and T-Pot 24.04.1; that historical version pairing should not be assumed to be the current upstream recommendation.

## Historical experiment

The team's technical report documented the following results from its October 2026 experiment:

| Measurement | Reported result |
|---|---:|
| 24-hour event export (6 October 2026) | 360,864 events |
| Source IPs / countries in that export | 5,635 / 67 |
| Training period (5–15 October 2026) | 446,402 events aggregated into 26,055 rows |
| Later scoring run | 26,026 windows and 515 anomalies |
| Severity distribution | 199 low / 164 medium / 71 high / 81 critical |

These are the report's historical observations, not current telemetry, an accuracy metric, or an independently reproduced benchmark. See the [employer brief](docs/employer-brief.md) and [limitations and roadmap](docs/limitations-and-roadmap.md) for context.

## Repository contents

| Path | Purpose |
|---|---|
| `hive-ml/` | Python pipeline, model training/scoring, sample-log generator, and dependency files |
| `docs/` | Employer brief, architecture, tutorials, Ubuntu installation, integration, Kibana, security, and roadmap guides |
| `docs/images/` | Selected Project HIVE dashboard and historical cost screenshots |
| `tests/` | Unit tests for parsing, filtering, feature windows, and synthetic data |
| `deploy/` | Example cron schedule for the scoring job |
| `.github/workflows/` | Automated test workflow for pushes and pull requests |

## Security, privacy, and licensing

- Never commit `.env` files, API keys, credentials, captured telemetry, trained model binaries, or cloud deployment identifiers.
- Only process telemetry you are authorised to collect and handle. Do not execute captured payloads.
- External reputation lookups disclose the queried IP address to a third-party provider; review privacy and usage requirements before enabling them.
- The repository does not yet include an open-source license. Because the project and report were produced by multiple people, the relevant rights holders must agree on licensing and reuse permissions. See [LICENSE-STATUS.md](LICENSE-STATUS.md).
- The included screenshots are reproduced from the team's Project HIVE technical documentation for this project. Their inclusion does not add a separate open-source license or grant unrelated reuse rights.

## References and credits

- [T-Pot by Telekom Security](https://github.com/telekom-security/tpotce) — upstream honeypot platform and installation reference.
- [scikit-learn Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html) — anomaly-detection implementation.
- [Elasticsearch Python client](https://www.elastic.co/guide/en/elasticsearch/client/python-api/current/index.html) — Elasticsearch integration reference.
- [Microsoft Azure documentation](https://learn.microsoft.com/azure/) — original cloud infrastructure reference.
- [AbuseIPDB API](https://docs.abuseipdb.com/) — optional IP reputation enrichment.

The README layout takes inspiration from the clear, sectioned documentation style used by the upstream T-Pot project. Project HIVE's content, screenshots, and identity remain separate.

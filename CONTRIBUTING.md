# Contributing to Project HIVE

Thanks for helping improve the educational HIVE project. Contributions should strengthen reproducibility, defensive analysis, privacy, testing, or clarity.

## Before proposing a change

1. Read [the security and ethics guide](docs/security-and-ethics.md).
2. Check existing issues so work is not duplicated.
3. Keep changes focused and explain the problem they solve.
4. Use only synthetic or explicitly authorised test data. Never attach private logs or captured payloads.

## Good first contributions

- Unit tests for event-field mapping and malformed input.
- Documentation updates and beginner-friendly explanations.
- Additional synthetic fixtures using reserved/non-routable addresses.
- Better handling of missing or inconsistent fields.
- Evaluation tooling based on documented synthetic labels.

## Development checks

From the repository root:

```bash
python -m pip install -r hive-ml/requirements.txt
python -m unittest discover -s tests -v
python -m compileall -q hive-ml tests
```

The offline workflow is documented in [docs/offline-quickstart.md](docs/offline-quickstart.md).

## Pull requests

- Explain the reason for the change and its user impact.
- Include or update tests for behavioural changes.
- Update docs when configuration, schema, or output changes.
- Do not include `.env`, tokens, raw telemetry, generated CSV/JSONL, model binaries, VM details, or dashboard exports containing live data.
- State what you tested and what remains untested.

## Scope

Do not contribute features that automate retaliation, execute captured payloads, or facilitate access to systems without authorisation. This repository is for defensive research and learning.

## Licensing

The source archive comes from a multi-person team project and does not contain a confirmed open-source license. Until rights holders approve a license, contributions can be proposed for review, but contributors should not assume they have permission to redistribute the project or its code. See [LICENSE-STATUS.md](LICENSE-STATUS.md).

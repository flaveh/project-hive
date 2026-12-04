# Limitations and development roadmap

## Documented limitations

The original technical report identifies the following limitations:

| Limitation | Why it matters | Suggested next step |
|---|---|---|
| Fixed 2% contamination | Produces a fixed outlier share even on quiet days; no direct precision/recall measurement | Build labelled sessions and evaluate thresholds |
| Rule-based attack type | The label comes from simple evidence rules, not the model | Train and validate a supervised classifier on labelled windows |
| Collection gaps | VM downtime creates gaps in training and monitoring | Define reliable collection schedules and mark missing periods |
| One training period | Behaviour can drift over time | Evaluate periodic retraining with model version tracking |
| 128 GB disk and short retention | Limits on-host history | Use a larger disk or approved off-host archive |
| Optional reputation disabled | No reputation context in default live alerts | Evaluate privacy and provider terms before enabling it |
| Single VM / region | No redundancy | Decide whether a research deployment needs additional sensors |
| No automatic response | Analysts must triage manually | Consider safe notification and analyst workflow integrations; avoid auto-blocking without governance |

## Suggested learning roadmap

### Beginner

- Add normalisation tests for more event-field variants.
- Explain each feature with a small synthetic example.
- Add a glossary and diagrams to the README.

### Intermediate

- Add labelled synthetic scenarios and measure precision, recall, F1 and confusion matrices.
- Compare different contamination values and severity thresholds.
- Add structured logs and more robust handling of malformed input.
- Add schema/version checks to the exported datasets.

### Advanced

- Evaluate supervised models against the Isolation Forest baseline.
- Study drift detection and periodic retraining.
- Add reproducible experiment manifests and data/version provenance.
- Add dashboard validation and alert-quality review workflows.

Any roadmap item is future work until a contributor implements and tests it.

# Repository publishing and maintenance

The canonical repository is [flaveh/project-hive](https://github.com/flaveh/project-hive). This document is for maintainers adding or updating files. Before public release or relicensing, obtain approval from the other rights holders and follow `LICENSE-STATUS.md`.

## Review before every push

```bash
git status --short
git diff --stat
git diff --check
```

Confirm that no `.env`, `.csv`, `.jsonl`, `.joblib`, raw logs, secrets, private IP allow-lists, or deployment-specific cloud identifiers are staged.

## Update an existing clone

```bash
git pull --ff-only origin main
git add README.md docs hive-ml tests deploy .github CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md LICENSE-STATUS.md .gitignore
git status --short
python -m unittest discover -s tests -v
git diff --cached --check
git commit -m "Update Project HIVE documentation and pipeline"
git push origin main
```

Use the Ubuntu/Linux Bash commands shown above. Never add generated files or private lab data to the commit.

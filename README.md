# ExtensionGuard AI — Malicious Browser Extension Detection

A local research prototype for static inspection of Chrome extension ZIP/CRX packages. It parses the manifest, scans JavaScript source for configurable indicators, computes an explainable risk score, stores scan history in SQLite, and creates PDF reports.

## Important research limitations
- The app **never executes** uploaded extension code and never installs extensions.
- Static indicators are heuristics, not proof. Minification, obfuscation, benign use of APIs, and runtime behavior affect results.
- The app starts without an ML model. It does **not** invent a prediction. ML scoring is enabled only after training `models/extension_model.joblib` from a real labelled feature CSV.
- Do not report model accuracy until you have run an evaluation on a held-out dataset. Avoid training/testing leakage by splitting by extension identity/publisher where possible.
- The included dataset file is a schema/template only, not a labelled benchmark.

## Run locally
Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Training an ML model
Prepare `dataset/extensions_features.csv` with one row per extension and numeric feature columns matching scanner feature names. Required target:
- `label=0`: benign (verified source)
- `label=1`: malicious (confirmed malicious sample)

At minimum include numeric columns such as `js_eval`, `js_cookie_access`, `js_remote_script`, `permission_count`, `host_all_urls`, `js_file_count`, and binary `perm_*` columns. The trainer uses the numeric columns present in the CSV, stores that exact feature schema, and uses zero for missing runtime features.

```bash
python train_model.py --data dataset/extensions_features.csv
```
The script prints accuracy, precision, recall, F1, confusion matrix, and saves the trained model. Keep `models/evaluation.json` with your dissertation evidence. A small convenience sample is not statistically representative; collect a larger, diverse dataset and report class balance, source, date, deduplication, and split methodology.

## Suggested dataset acquisition and labelling protocol
1. Collect benign extensions from official Chrome Web Store listings; record extension ID, version, acquisition date, publisher, and source. Do not assume popularity alone proves benignity.
2. Collect malicious samples only from reputable research feeds or academic datasets, following institutional safety policy. Keep samples offline and access-controlled.
3. Extract the same feature schema from every package using the scanner. Do not execute samples.
4. Have two reviewers independently label evidence; resolve disagreements and record confidence.
5. Deduplicate by extension ID and file hash. Split by extension identity (not random file versions) to reduce leakage.
6. Preserve dataset provenance and remove personal/user data.

This repository intentionally does not include malware binaries or claim experimental metrics.

## Risk scoring
Static score = 40% permission score + 60% JavaScript indicator score, each capped at 100. If a trained model exists, final score = 75% static score + 25% model malicious probability. Thresholds: 0–30 Safe, 31–60 Suspicious, 61–100 Malicious. These are initial demonstration thresholds and should be calibrated on validation data.

## Security controls
- ZIP traversal and absolute-path checks
- file count, expanded-size, per-file-size and path-depth limits
- temporary extraction directory
- extension code is read as text only, never run
- 25 MB request limit and extension allowlist
- CRX2/CRX3 payload parsing for ZIP content

## Project structure
See the repository tree. SQLite database and uploaded temporary package files are local runtime artifacts; source packages are deleted after each scan.

## Academic report outline
1. Introduction and problem statement
2. Literature review and existing systems
3. Proposed architecture and threat model
4. Feature engineering and static analysis rules
5. Dataset protocol and ethical handling
6. ML methodology and measured evaluation
7. Explainability and risk scoring
8. Security testing and results
9. Limitations, conclusion, and future work

## Test
```bash
python -m unittest discover -s tests -v
```

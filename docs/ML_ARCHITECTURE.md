# CyberGrid 2.0 — Hybrid ML Architecture

## Scope

CyberGrid 2.0 adds a separate ML analysis path to the existing Flask + React application. The original rule-based engine, multiprocessing engine, TCP/JSON-RPC workers, MPI job, benchmark suite, and rectangular worker dashboard are retained.

## Feature representation

The parser's canonical records are aggregated per `source_ip`. Features include event count, failed/successful/denied counts, failure and success ratios, unique users/services, events per minute, observation span, and early-morning event ratio.

The unit of ML scoring is one IP-level behavioural profile, not one raw log line. Consequently, the `records_scored` field means source IP profiles scored, while `parsed_records` means raw log records parsed.

## Models

1. **Isolation Forest:** fitted to the current dataset's scaled IP-level feature vectors. The contamination setting controls the expected outlier proportion.
2. **Local Outlier Factor:** fitted in novelty=False mode to the same dataset; it identifies local density outliers.
3. **Random Forest:** a supervised demonstration classifier trained on deterministic synthetic normal/attack feature profiles generated in `models.py`. These profiles are not externally validated ground-truth labels. Its output must not be presented as a production-calibrated probability.

The two unsupervised detector scores are normalized within the current dataset for the composite display score. Therefore, hybrid scores are relative to the dataset and should not be compared across unrelated datasets as calibrated risk probabilities.

## Hybrid score

The current demonstration score combines normalized Isolation Forest and LOF scores with the Random Forest attack-class probability. It is a transparent prioritization score, not a mathematically calibrated probability of compromise. A model trigger is recorded separately for each algorithm.

## API

- `GET /api/ml/status`
- `POST /api/ml/analyze` with `{ "dataset_id": "BENCH-CSV-20K", "contamination": 0.08 }`

The endpoint returns model summaries, IP-level anomaly findings, feature values, inference duration, and an explicit interpretation notice.

## PDC boundaries

The existing sequential, multiprocessing, TCP/JSON-RPC and MPI endpoints continue to run the existing deterministic rule pipeline. The new ML route is a separate ML inference workflow in this version; it does not claim that TCP/RPC or MPI performs distributed ML training or inference. The existing PDC demonstrations and benchmark measurements remain available and unchanged. A subsequent extension can add a shared model artifact and worker-side ML inference to each transport after model consistency and serialization are tested.

## Validation

`backend/tests/test_ml.py` checks feature aggregation and the presence/shape of all three model outputs. Existing tests continue to cover the original PDC system. Full Flask API integration tests should be run on the user's Windows machine after installing `requirements.txt`, because the current build environment did not have Flask installed.

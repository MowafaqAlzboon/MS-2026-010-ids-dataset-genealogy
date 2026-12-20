# The Genealogy of Public Intrusion Detection Datasets: Hidden Row Reuse Across Kaggle Copies and Its Effect on Cross-Dataset Evaluation

Code and aggregated results of the study **The Genealogy of Public Intrusion Detection Datasets: Hidden Row Reuse Across Kaggle Copies and Its Effect on Cross-Dataset Evaluation** (MS-2026-010).

Author: Mowafaq Salem Alzboon, College of Applied Medical Sciences, Amman Arab University, Jordan (m.alzboon@aau.edu.jo).

## Contents
- `code/` — the analysis code that produced the results.
- `results/tables/` — the frozen result tables reported in the paper (aggregated numbers only; no individual-level records).
- `SHA256SUMS.json` — SHA-256 fingerprint of every file in this repository.

## Data
Public Kaggle copies of CIC-IDS2017, CSE-CIC-IDS2018, CIC-DDoS2019, IoT-DH and DDoS attack SDN. The source data are public and are not redistributed here; the code reads them from their public sources.

## How the analysis was run
PART 1 — The analysis that ran (Kaggle notebook genealogy-010, version 2, 20/12/2026, CPU, 21.5 minutes; frozen in 03_results/packages/sha256.json)

- Code: genealogy.py (SHA-256 bff97962…, byte-identical locally and on Kaggle; uploaded as private dataset code-genealogy-010-v2). Version 1 (code 136ee31c…, exact keys only) ran first; its results are kept in the notebook history and are not used: exact keys missed copies whose numbers had been rounded or stored as float32 during cleaning, so version 2 adds near-duplicate keys.
- Data: six public Kaggle copies read from /kaggle/input, at most 3,000,000 rows each (files in name order): chethuhn/network-intrusion-dataset (CIC-IDS2017 MachineLearningCVE CSV, 8 files, 2,830,743 rows); dhoogla/cicids2017 (a cleaned parquet copy of CIC-IDS2017, 8 files, 2,313,810 rows); solarmainframe/ids-intrusion-csv (CSE-CIC-IDS2018 CSV, 10 files, capped at 3,000,000 rows); dhoogla/cicddos2019 (cleaned parquet copy of CIC-DDoS2019, 17 files, 431,371 rows); syaifuddin IoT-DH (13 feature columns) and the DDoS attack SDN data (19 columns), which share fewer than 20 columns with the CICFlowMeter family and are only described (T1).
- Method: column names normalised (lower case, letters and digits only); identifiers, addresses, ports, timestamps and labels dropped; numeric columns with at least 90 percent valid values kept. Row fingerprints over the columns shared by each pair: exact (6 decimals) and near-duplicate (every value rounded to 4 significant digits). Overlap of distinct rows: share of A found in B, of B found in A, Jaccard (T2). Within-dataset duplicate share of near-duplicate keys (T1). Cross-dataset effect (T3): random forest (200 trees, depth 20, seed 2026) trained on 500,000 rows of A (binary label: benign versus attack) and tested on 1,000,000 rows of B, macro F1 and attack recall on all test rows and on test rows whose near-duplicate key does not occur in A ("unseen"); run only for pairs with at least 1 percent overlap.
- NOT done: no mapping of the many column-name variants beyond normalisation (CIC-IDS2017 and CSE-CIC-IDS2018 share only 27 to 29 columns after it); no dedicated cleaning of each copy; no per-attack-class analysis; the 2018 data were capped at 3 million rows of 16 million; one seed; no tuning. Overlap of rows means identical flow feature vectors, not the same captured flow.

## License
Code: MIT License. Result tables: CC BY 4.0.

## Citation
Please cite the article (details will be added on publication) and this repository's DOI.

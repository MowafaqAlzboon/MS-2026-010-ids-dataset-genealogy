"""MS-2026-010: the genealogy of public intrusion detection datasets: undeclared row reuse and its effect on
cross-dataset evaluation.

    python genealogy.py <out folder> [--cap 3000000] [--min-cols 20]

Fixed before any overlap is seen (decisions recorded in the project, 20/12/2026):
- datasets: every CSV or parquet file attached under /kaggle/input, grouped by Kaggle dataset (owner/slug); each
  group is one dataset as published on Kaggle;
- columns: names normalised (lower case, no spaces, underscores, dots or slashes); identifiers and time removed
  (flow id, source and destination address and port, timestamp, label, attack category) before matching;
- row key: the remaining feature values rounded to 6 decimal places, hashed (64-bit) over the columns that two
  datasets share; a pair is compared only if it shares at least --min-cols feature columns; duplicates inside a
  dataset are counted once;
- overlap (T2): containment of A in B = share of A's distinct keys present in B, both directions, and Jaccard;
  within-dataset duplicate share (T1);
- effect (T3): for each pair with containment of B in A of at least 1 percent and a binary label in both (benign or
  normal = 0, anything else = 1), a random forest (200 trees, depth 20, seed 2026) trained on up to 500,000 rows of
  A is tested on B, once on all of B and once on B without the rows whose key appears in A; macro F1 and attack
  recall for both, and the difference;
- rows read per dataset are capped at --cap (first rows of each file in file order) and the cap is reported.
Only aggregated numbers are written.
"""
import glob
import json
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

T0 = time.time()
OUT = Path(sys.argv[1])
ARG = {a: sys.argv[i + 1] for i, a in enumerate(sys.argv) if a.startswith("--") and i + 1 < len(sys.argv)}
CAP = int(ARG.get("--cap", 3_000_000))
MINC = int(ARG.get("--min-cols", 20))
SIG = int(ARG.get("--sig", 4))          # near-duplicate key: values rounded to SIG significant digits (v2)
SEED = 2026
TAB = OUT / "tables"
TAB.mkdir(parents=True, exist_ok=True)
LOG = open(OUT / "run_log.txt", "a", encoding="utf-8")
DROP = re.compile(r"^(flowid|srcip|dstip|sourceip|destinationip|srcport|dstport|sourceport|destinationport|timestamp|"
                  r"stime|ltime|label|attackcat|attack|class|category|subcategory|unnamed\d*|id|simillarhttp|inbound)$")


def log(*a):
    s = f"[{time.time() - T0:8.1f}s] " + " ".join(str(x) for x in a)
    print(s, flush=True)
    LOG.write(s + "\n")
    LOG.flush()


def norm(c):
    return re.sub(r"[\s_./\\-]+", "", str(c).strip().lower())


def groups():
    g = defaultdict(list)
    for f in glob.glob("/kaggle/input/**/*", recursive=True):
        p = Path(f)
        if p.is_file() and p.suffix.lower() in (".csv", ".parquet"):
            parts = p.relative_to("/kaggle/input").parts
            key = "/".join(parts[1:3]) if parts[0] == "datasets" and len(parts) > 3 else parts[0]
            g[key].append(f)
    return {k: sorted(v) for k, v in g.items()}


def read(files):
    parts, n = [], 0
    for f in files:
        if n >= CAP:
            break
        try:
            d = pd.read_parquet(f) if f.endswith(".parquet") else pd.read_csv(f, low_memory=False, nrows=CAP - n,
                                                                              encoding_errors="replace")
        except Exception as ex:
            log("skip", Path(f).name, type(ex).__name__)
            continue
        d.columns = [norm(c) for c in d.columns]
        d = d.loc[:, ~pd.Index(d.columns).duplicated()]
        parts.append(d)
        n += len(d)
    if not parts:
        return None
    d = pd.concat(parts, ignore_index=True, sort=False)
    lab = next((c for c in ("label", "class", "attack") if c in d.columns), None)
    y = None
    if lab is not None:
        s = d[lab].astype(str).str.strip().str.lower()
        y = (~s.isin(["benign", "normal", "0", "0.0", "false"])).astype(np.int8).to_numpy()
    feats = [c for c in d.columns if not DROP.match(c)]
    X = d[feats].apply(pd.to_numeric, errors="coerce")
    X = X.loc[:, X.notna().mean() > 0.9]
    return X, y, n


def keys(X, cols, sig=None):
    """Row fingerprints over the shared columns: exact (6 decimals) or, with sig, rounded to sig significant digits,
    so that copies differing only by float32 storage or rounding during cleaning still match (v2)."""
    Z = X[cols].astype(float).replace([np.inf, -np.inf], np.nan).fillna(-1e30).to_numpy()
    if sig:
        a = np.abs(Z)
        e = np.where(a > 0, np.floor(np.log10(np.where(a > 0, a, 1))), 0)
        m = 10.0 ** (sig - 1 - e)
        Z = np.round(Z * m) / m
    else:
        Z = np.round(Z, 6)
    return pd.util.hash_pandas_object(pd.DataFrame(Z), index=False).to_numpy()


def main():
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import f1_score, recall_score
    G = groups()
    log("datasets", len(G), {k: len(v) for k, v in G.items()})
    data, t1 = {}, []
    for k, files in G.items():
        r = read(files)
        if r is None:
            continue
        X, y, n = r
        data[k] = (X, y)
        h = keys(X, list(X.columns), SIG)
        t1.append({"dataset": k, "files": len(files), "rows_read": len(X), "capped": n >= CAP, "feature_columns": X.shape[1],
                   "has_binary_label": y is not None, "attack_share": float(y.mean()) if y is not None else np.nan,
                   "duplicate_row_share": 1 - len(np.unique(h)) / len(h)})
        log(k, "rows", len(X), "cols", X.shape[1])
    pd.DataFrame(t1).to_csv(TAB / "T1_datasets.csv", index=False)
    names = sorted(data)
    t2, t3 = [], []
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            Xa, ya = data[a]
            Xb, yb = data[b]
            cols = sorted(set(Xa.columns) & set(Xb.columns))
            row = {"A": a, "B": b, "shared_columns": len(cols)}
            if len(cols) < MINC:
                t2.append({**row, "note": f"fewer than {MINC} shared columns"})
                continue
            ea, eb = np.unique(keys(Xa, cols)), np.unique(keys(Xb, cols))
            ei = np.intersect1d(ea, eb, assume_unique=True)
            row.update({"exact_A_in_B": len(ei) / len(ea), "exact_B_in_A": len(ei) / len(eb)})
            ka, kb = keys(Xa, cols, SIG), keys(Xb, cols, SIG)
            ua, ub = np.unique(ka), np.unique(kb)
            inter = np.intersect1d(ua, ub, assume_unique=True)
            row.update({"distinct_A": len(ua), "distinct_B": len(ub), "shared_distinct": len(inter),
                        "A_in_B": len(inter) / len(ua), "B_in_A": len(inter) / len(ub),
                        "jaccard": len(inter) / (len(ua) + len(ub) - len(inter))})
            t2.append(row)
            log(a, "|", b, "shared", len(inter), "A_in_B", round(row["A_in_B"], 4), "B_in_A", round(row["B_in_A"], 4))
            for (s, ys, Xs, ks), (t, yt, Xt, kt) in (((a, ya, Xa, ka), (b, yb, Xb, kb)), ((b, yb, Xb, kb), (a, ya, Xa, ka))):
                share = np.isin(np.unique(kt), np.unique(ks)).mean()
                if share < 0.01 or ys is None or yt is None or ys.min() == ys.max():
                    continue
                rng = np.random.default_rng(SEED)
                tr = rng.choice(len(Xs), min(500_000, len(Xs)), replace=False)
                Ftr = Xs[cols].to_numpy(np.float32)[tr]
                Ftr = np.nan_to_num(Ftr, posinf=0, neginf=0)
                m = RandomForestClassifier(200, max_depth=20, n_jobs=-1, random_state=SEED).fit(Ftr, ys[tr])
                te = rng.choice(len(Xt), min(1_000_000, len(Xt)), replace=False)
                Fte = np.nan_to_num(Xt[cols].to_numpy(np.float32)[te], posinf=0, neginf=0)
                p, yy = m.predict(Fte), yt[te]
                seen = np.isin(kt[te], ks)
                res = {"train": s, "test": t, "test_rows": len(te), "test_rows_seen_in_train": int(seen.sum()),
                       "macroF1_all": f1_score(yy, p, average="macro"), "attack_recall_all": recall_score(yy, p, zero_division=0)}
                if (~seen).sum() > 100:
                    res.update({"macroF1_unseen": f1_score(yy[~seen], p[~seen], average="macro"),
                                "attack_recall_unseen": recall_score(yy[~seen], p[~seen], zero_division=0)})
                    res["macroF1_drop"] = res["macroF1_all"] - res["macroF1_unseen"]
                t3.append(res)
                log("eval", s, "->", t, round(res["macroF1_all"], 4), round(res.get("macroF1_unseen", np.nan), 4))
    pd.DataFrame(t2).to_csv(TAB / "T2_pairwise_overlap.csv", index=False)
    pd.DataFrame(t3).to_csv(TAB / "T3_cross_dataset_effect.csv", index=False)
    (TAB / "T0_run.json").write_text(json.dumps({"cap": CAP, "min_cols": MINC, "sig": SIG, "seed": SEED, "datasets": names,
                                                 "minutes": round((time.time() - T0) / 60, 1)}, indent=1))
    log("DONE", round((time.time() - T0) / 60, 1), "min")


if __name__ == "__main__":
    main()

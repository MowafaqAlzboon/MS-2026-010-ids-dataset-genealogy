"""R-83 - sensitivity of the near-duplicate key to the rounding precision (MS-2026-010).

The independent review of 22 December 2026 noted that the precision of 4 significant
digits "was chosen after a first look" and that no other precision was tested, although
the main result - 3.0 percent of rows matching exactly against 99.6 percent at 4 digits -
may largely be float32 storage against float64.

This runs the frozen analysis at 3, 4, 5, 6 and 7 significant digits and combines the
pairwise overlap tables into T4_precision_sensitivity.csv. genealogy.py is unchanged:
--sig is already one of its arguments.
"""
import glob
import hashlib
import os
import shutil
import subprocess
import sys

import pandas as pd

W = "/kaggle/working"
src = [f for f in glob.glob("/kaggle/input/**/genealogy.py", recursive=True)][0]
shutil.copy(src, W + "/genealogy.py")
print("genealogy.py sha256", hashlib.sha256(open(src, "rb").read()).hexdigest(), flush=True)

rows = []
for sig in (3, 4, 5, 6, 7):
    out = "%s/out_sig%d" % (W, sig)
    r = subprocess.run([sys.executable, "-u", W + "/genealogy.py", out, "--sig", str(sig)])
    print("sig", sig, "exit", r.returncode, flush=True)
    if r.returncode != 0:
        continue
    t2 = os.path.join(out, "tables", "T2_pairwise_overlap.csv")
    if os.path.exists(t2):
        d = pd.read_csv(t2)
        d.insert(0, "sig", sig)
        rows.append(d)
    t1 = os.path.join(out, "tables", "T1_datasets.csv")
    if os.path.exists(t1):
        pd.read_csv(t1).assign(sig=sig).to_csv("%s/T1_sig%d.csv" % (W, sig), index=False)

if rows:
    allt = pd.concat(rows, ignore_index=True)
    allt.to_csv(W + "/T4_precision_sensitivity.csv", index=False)
    print(allt.to_string(), flush=True)
print("DONE", flush=True)

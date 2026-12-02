"""
evaluate.py - detector metrics, paired significance tests and latency.

Used by the notebook for both platforms:
  * detector_metrics  : precision / recall / F1 / FPR of a 0-1 detector
  * mcnemar_exact     : exact (binomial) McNemar test on paired decisions
  * template_of       : Linux capture name -> activity template (drops _rN)
  * linux_context_cols: the name-free features used as "context" on Linux
  * time_per_graph    : wall-clock cost of graph building + feature extraction
"""
import time
from math import comb
from pathlib import Path

import numpy as np
import pandas as pd

from provenance import INDICATORS, parse_audit_log, link_parents, build_graph, task_subtree, extract_features

# Context = behavioural indicators + structure + command-line shape. No feature
# here is derived from which binaries ran (n_lotl_binaries is left out).
LINUX_STRUCTURE = ["n_processes", "chain_depth", "max_fanout", "exec_edges", "shell_spawns_shell",
                   "max_cmdline_len", "mean_cmdline_entropy", "max_cmdline_entropy"]
linux_context_cols = INDICATORS + LINUX_STRUCTURE


def template_of(capture: str) -> str:
    return pd.Series([capture]).str.replace(r"_r\d+$", "", regex=True).iloc[0]


def detector_metrics(y, pred) -> dict:
    y = np.asarray(y).astype(int); pred = np.asarray(pred).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=round(p, 3), recall=round(r, 3),
                F1=round(f1, 3), FPR=round(fp / (fp + tn), 3) if fp + tn else 0.0)


def mcnemar_exact(y, pred_a, pred_b) -> dict:
    """Paired comparison of two detectors' correctness on the same units.
    b = a right & b wrong, c = a wrong & b right; two-sided binomial p-value."""
    y = np.asarray(y).astype(int)
    ok_a = np.asarray(pred_a).astype(int) == y
    ok_b = np.asarray(pred_b).astype(int) == y
    b = int((ok_a & ~ok_b).sum()); c = int((~ok_a & ok_b).sum()); n = b + c
    if n == 0:
        return dict(a_only_correct=b, b_only_correct=c, p=1.0)
    k = min(b, c)
    p = min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)
    return dict(a_only_correct=b, b_only_correct=c, p=float(p))


def cluster_bootstrap_acc_diff(y, pred_a, pred_b, groups, n_boot=2000, seed=0) -> dict:
    """Accuracy(b) - accuracy(a) with a 95% CI from resampling whole groups.
    Unlike McNemar, this does not treat repeated runs of one template (or
    units of one dataset) as independent."""
    rng = np.random.default_rng(seed)
    y = np.asarray(y).astype(int); groups = np.asarray(groups)
    ok_a = (np.asarray(pred_a).astype(int) == y).astype(float)
    ok_b = (np.asarray(pred_b).astype(int) == y).astype(float)
    ug = np.unique(groups); idx = {g: np.where(groups == g)[0] for g in ug}
    d = []
    for _ in range(n_boot):
        t = np.concatenate([idx[g] for g in rng.choice(ug, size=len(ug), replace=True)])
        d.append(ok_b[t].mean() - ok_a[t].mean())
    d = np.array(d)
    lo, hi = np.percentile(d, [2.5, 97.5])
    p = max(2 * min((d <= 0).mean(), (d >= 0).mean()), 1 / n_boot)
    return dict(delta_acc=round(float(ok_b.mean() - ok_a.mean()), 3), lo=round(float(lo), 3), hi=round(float(hi), 3), p=float(p))


def time_per_graph(paths, repeats=3) -> pd.Series:
    """Milliseconds per capture for parse -> link -> graph -> subtree -> features."""
    out = []
    for p in paths:
        best = float("inf")
        for _ in range(repeats):
            t = time.perf_counter()
            extract_features(task_subtree(build_graph(link_parents(parse_audit_log(p)))))
            best = min(best, time.perf_counter() - t)
        out.append(best * 1000)
    return pd.Series(out, index=[Path(p).stem for p in paths])

"""
hypothesis_test.py - does execution context add information beyond binary names?

Three models with identical settings (logistic regression by default, or a
random forest with model="rf"), each given one view
of a unit's provenance graph:
  * names    : which binaries occur (bag of process image names)
  * context  : behavioural indicators + structural features (no names)
  * both     : names + context
Evaluation uses grouped cross-validation, so a model is always scored on
groups it never trained on (OTRF: leave-one-dataset-out; Linux: leave one
activity template out, so the five rounds of a template stay together).
Differences in ROC-AUC between models are tested with a paired bootstrap
over groups (clusters), which respects that units from one group are not
independent.
"""
import numpy as np
import pandas as pd
from sklearn.feature_extraction import DictVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, precision_recall_fscore_support
from sklearn.model_selection import LeaveOneGroupOut, GroupKFold


def name_bag(g, exclude_context=True, strip=(".exe",)):
    out = {}
    for n in g.nodes:
        a = g.nodes[n]
        if exclude_context and a.get("context"):
            continue
        c = str(a.get("comm", "")).lower()
        for s in strip:
            c = c.removesuffix(s)
        if c:
            out["name=" + c] = 1
    return out


def grouped_scores(X_dicts, y, groups, n_splits=None, seed=0, model="lr"):
    """Out-of-group predicted probabilities for a list of feature dicts."""
    y = np.asarray(y); groups = np.asarray(groups)
    cv = LeaveOneGroupOut() if n_splits is None else GroupKFold(n_splits=n_splits)
    p = np.zeros(len(y))
    for tr, te in cv.split(X_dicts, y, groups):
        if len(set(y[tr])) < 2:
            p[te] = y[tr].mean(); continue
        vec = DictVectorizer(sparse=True)
        Xtr = vec.fit_transform([X_dicts[i] for i in tr]); Xte = vec.transform([X_dicts[i] for i in te])
        if model == "rf":
            clf = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced", random_state=seed)
        else:
            clf = LogisticRegression(C=1.0, class_weight="balanced", max_iter=2000, random_state=seed)
        clf.fit(Xtr, y[tr]); p[te] = clf.predict_proba(Xte)[:, 1]
    return p


def cluster_bootstrap_auc_diff(y, p_a, p_b, groups, n_boot=2000, seed=0):
    """AUC(a) - AUC(b) with a 95% CI from resampling whole groups."""
    rng = np.random.default_rng(seed)
    y = np.asarray(y); groups = np.asarray(groups)
    ug = np.unique(groups); idx = {g: np.where(groups == g)[0] for g in ug}
    diffs = []
    for _ in range(n_boot):
        take = np.concatenate([idx[g] for g in rng.choice(ug, size=len(ug), replace=True)])
        if len(set(y[take])) < 2:
            continue
        diffs.append(roc_auc_score(y[take], p_a[take]) - roc_auc_score(y[take], p_b[take]))
    diffs = np.array(diffs)
    point = roc_auc_score(y, p_a) - roc_auc_score(y, p_b)
    lo, hi = np.percentile(diffs, [2.5, 97.5])
    p_two = 2 * min((diffs <= 0).mean(), (diffs >= 0).mean())
    return point, lo, hi, max(p_two, 1 / len(diffs))


def summarize(y, p, thr=0.5):
    pr, rc, f1, _ = precision_recall_fscore_support(y, (p >= thr).astype(int), average="binary", zero_division=0)
    fp = int(((p >= thr) & (np.asarray(y) == 0)).sum()); tn = int(((p < thr) & (np.asarray(y) == 0)).sum())
    return dict(AUC=round(roc_auc_score(y, p), 3), precision=round(pr, 3), recall=round(rc, 3),
                F1=round(f1, 3), FPR=round(fp / max(fp + tn, 1), 3))


def run(features_df, graphs, unit_col, group_col, context_cols, n_splits=None, model="lr"):
    """Return (table, predictions, comparisons) for names / context / both."""
    y = (features_df["label"] == "malicious").astype(int).values
    groups = features_df[group_col].values
    names = [name_bag(graphs[u]) for u in features_df[unit_col]]
    ctx = [{c: float(v) for c, v in zip(context_cols, row)} for row in features_df[context_cols].values]
    both = [{**a, **b} for a, b in zip(names, ctx)]
    preds = {k: grouped_scores(X, y, groups, n_splits, model=model) for k, X in
             [("names", names), ("context", ctx), ("both", both)]}
    table = pd.DataFrame([dict(model=k, **summarize(y, p)) for k, p in preds.items()])
    comps = []
    for a, b in [("both", "names"), ("context", "names")]:
        d, lo, hi, pv = cluster_bootstrap_auc_diff(y, preds[a], preds[b], groups)
        comps.append(dict(comparison=f"{a} - {b}", delta_AUC=round(d, 3), CI95=f"[{lo:.3f}, {hi:.3f}]", p=round(pv, 4)))
    return table, preds, pd.DataFrame(comps)

"""
eval_otrf.py - held-out Windows evaluation on the OTRF Security Datasets.

Uses the frozen detector (sysmon.py: execution units, win_features,
win_baseline) without modification. Ground truth comes from otrf_labels.py
(adversary views). The 13 pilot datasets used while writing the Windows
indicators are excluded, so every dataset evaluated here is unseen.
"""
from pathlib import Path

import pandas as pd

import sysmon as W
import otrf_labels as L

PILOT = set(W.PILOT_LABELS)


def _pid(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _annotate(g, df_idx):
    """Attach host / pid (and the context parent's pid) to graph nodes."""
    for n in g.nodes:
        a = g.nodes[n]
        if a.get("context"):
            row = df_idx.get(n[4:])
            a["host"] = row["host"] if row is not None else ""
            a["parent_pid"] = _pid(row["ppid"]) if row is not None else None
        else:
            row = df_idx.get(n)
            a["host"] = row["host"] if row is not None else ""
            a["pid"] = _pid(row["pid"]) if row is not None else None


def load_heldout(json_root, meta_dir, include_pilot=False):
    meta = L.load_metadata(meta_dir)
    rows, graphs, skipped = [], {}, []
    for d in sorted(Path(json_root).iterdir()):
        if not d.is_dir():
            continue
        tactic, ds = d.name.split("__", 1) if "__" in d.name else ("?", d.name)
        if ds in PILOT and not include_pilot:
            continue
        files = sorted(p for p in d.rglob("*.json") if "__MACOSX" not in p.parts and not p.name.startswith("._"))
        y = meta.get(ds)
        if y is None:
            skipped.append((ds, "no metadata")); continue
        view = (y.get("simulation") or {}).get("adversary_view") or ""
        ops = [L._tokens(c) for c in L.operator_commands(view)]
        agents = L.agent_pids(view)
        techs = sorted({f"T{m.get('technique','').lstrip('T')}" + (f".{m['sub-technique']}" if m.get("sub-technique") else "")
                        for m in (y.get("attack_mappings") or [])})
        n_units = 0
        for f in files:
            df = W.parse_sysmon(f)
            if df.empty:
                continue
            idx = {r["node"]: r for r in df.to_dict("records")}
            for i, g in enumerate(W.execution_units(df)):
                text = " ".join(g.nodes[n]["cmdline"] + " " + g.nodes[n]["exe"] for n in g.nodes).lower()
                if W.SIDE_EFFECT.search(text):
                    continue
                _annotate(g, idx)
                mal, why = L.unit_is_malicious(g, ops, agents)
                name = f"{ds}#{f.stem[-6:]}#{i}"
                feat = W.win_features(g)
                root = next(n for n in g.nodes if g.nodes[n]["context"])
                chain = [g.nodes[root]["comm"]] + [g.nodes[k]["comm"] for k in list(__import__("networkx").dfs_preorder_nodes(g, root))[1:6]]
                if not mal and L.manual_label(ds, " > ".join(chain)):
                    mal, why = True, "manual review"
                rows.append(dict(unit=name, dataset=ds, tactic=tactic, label="malicious" if mal else "benign",
                                 label_reason=why, techniques=",".join(techs), chain=" > ".join(chain),
                                 baseline=W.win_baseline(g), **feat))
                graphs[name] = g
                n_units += 1
        if n_units == 0:
            skipped.append((ds, "no Sysmon process-creation events"))
    return pd.DataFrame(rows), graphs, skipped

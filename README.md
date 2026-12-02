# Behavior-Based Detection of Living-off-the-Land Attacks Using Process-Provenance Telemetry

IT 7178 semester research project. Olaoluwa E. Sipeolu, Georgia Southern University.

**Hypothesis.** When attackers and administrators run the same trusted binaries (`curl`, `chmod`,
`base64`, `python3`, `crontab`, ...), the execution context of a process (parent/child lineage, the
chain it belongs to, its command line) separates malicious from benign activity better than the
binary names alone.

**Result in one paragraph.** On 410 Linux `auditd` runs of 41 templates, including 120 benign runs
built from the same binaries as the attacks, a name-only baseline had a false-positive rate of 0.733 on
those hard negatives and the frozen provenance score 0.083 at full recall (F1 0.971 vs 0.622). Learned
models tested on held-out activity favored context over names in all four configurations (logistic regression
and random forest, leave-one-template-out and leave-one-technique-out; ROC-AUC 0.875-0.958 vs 0.790-0.844),
but the 95% cluster-bootstrap interval excluded zero only for logistic regression with leave-one-template-out
(0.958 vs 0.826, CI [0.002, 0.261]). On 638 held-out Windows units from 86 OTRF datasets, where benign
activity rarely involves LotL binaries, names alone were sufficient and the frozen Windows indicators did not
generalize. All numbers come from the
executed notebook.

## Repository layout
```
LotL_Provenance_Detection.ipynb            notebook (run this; Colab works)
LotL_Provenance_Detection_executed.ipynb   same notebook with all outputs
LotL_Provenance_Detection_executed.pdf     PDF of the executed notebook
src/provenance.py      Linux auditd parser, provenance graphs, 11 indicators, name baseline   (frozen)
src/sysmon.py          Windows Sysmon EID 1 parser, execution units, 10 indicators, baseline (frozen)
src/otrf_labels.py     OTRF ground truth from adversary_view metadata + manual review list
src/eval_otrf.py       held-out OTRF loader (excludes the 13 pilot datasets)
src/hypothesis_test.py names vs context vs both (logistic regression or random forest), grouped CV, cluster bootstrap
src/evaluate.py        metrics, exact McNemar, clustered accuracy test, timing
capture/capture_all.sh Linux data collection: 41 templates x 10 rounds
capture/lotl.rules     auditd rule file (execve/execveat, key lotl_exec)
capture/capture.sh     single-activity harness used for the 8 development captures
captures_v3/           the 410 raw auditd logs used for evaluation (2 Dec 2026)
captures/              8 development captures from the progress report (not evaluated)
data/otrf/             13 pilot datasets + fetch_all.sh (downloads all 114 OTRF Windows datasets)
report/                IEEE paper: main.tex, references.bib, generated tables/numbers, figures
```

## Freeze before evaluation
The detector code (`src/provenance.py`, `src/sysmon.py`) was last changed on 6 Nov 2026 and frozen
at commit `69aa4fe` (2 Dec 2026, 08:21 EST). The 410 evaluation runs were recorded afterwards
(09:45 to 10:17 EST the same day). `git diff 69aa4fe HEAD -- src/provenance.py src/sysmon.py` is empty.
The 8 development captures and the 13 OTRF pilot datasets are excluded from every reported number.

## How the Linux data was collected
Ubuntu Server 26.04 (ARM64) VM under UTM, audit rule
`-a always,exit -F arch=b64 -S execve,execveat -k lotl_exec`. Inside the VM, from `~/lotl`:
```
./capture_all.sh                          # rounds 1-10 (about 30 minutes)
FIRST_ROUND=6 ROUNDS=10 ./capture_all.sh  # add rounds 6-10 to an earlier 5-round run
```
Each round changes the payload command, the file touched, the permission mode and a random file
tag. Payloads are harmless (`id`, `whoami`, `uname`); the crontab and `~/.bashrc` are backed up and
restored.

## Reproducing the analysis
Open the notebook in Colab or Jupyter and run all cells. The first cell clones this repository if
needed and downloads the OTRF datasets (`data/otrf/fetch_all.sh`, about 60 MB). The notebook writes
the paper's figures, tables and `report/numbers.tex`; `report/main.tex` reads every result from them.
Requirements: `pip install -r requirements.txt`.

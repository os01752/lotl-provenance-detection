# Development captures (not used for evaluation)

These 8 `ausearch --raw` logs were recorded in October 2026 with `capture/capture.sh` on the first lab VM
and were used while writing the Linux indicators in `src/provenance.py`. Because the indicators were
developed on them, they are excluded from every reported result. The notebook shows them once for
completeness.

The evaluation data is in `../captures_v3/` (410 runs, recorded on 2 Dec 2026 after the detector was frozen).

| capture | label | ATT&CK |
|---|---|---|
| benign_sysinfo, benign_pkgquery, benign_useradmin, benign_logcheck, benign_netcheck | benign | |
| lotl_obfusc_shell | malicious | T1059.004 |
| lotl_download_exec | malicious | T1105 |
| lotl_cron_persist | malicious | T1053.003 |

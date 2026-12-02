"""
otrf_labels.py - ground truth for the OTRF held-out evaluation, derived from
each dataset's published *adversary view* (the operator's C2 / console log in
the dataset metadata), independently of the detector.

An execution unit is labelled malicious if
  (a) it contains, or descends from, an attacker agent process listed in the
      adversary view (Empire "Active agents" table: host + PID), or
  (b) one of its command lines matches a command the operator issued: the
      process's argument tokens overlap the operator command's tokens by at
      least 60% of the smaller set, with at least two shared tokens and at
      least one shared token that is not a generic word.
Everything else in the dataset is labelled benign (background activity of the
same hosts). These rules were fixed before the frozen detector was run on the
held-out datasets.
"""
import re
from pathlib import Path

import yaml

GENERIC = {
    "c:", "windows", "system32", "syswow64", "program", "files", "cmd", "cmd.exe", "/c", "/k",
    "powershell", "powershell.exe", "-command", "-c", "-nop", "-noprofile", "-exec", "bypass",
    "-executionpolicy", "-w", "hidden", "-windowstyle", "/q", "true", "false", "the", "and",
    "query", "get", "set", "new", "run", "start", "call", "list", "/s", "/f", "/v", "/d", "/t",
}
_TOK = re.compile(r"[\"'`]")


def _tokens(cmd: str) -> set:
    s = _TOK.sub(" ", cmd.lower()).replace("\\", " \\ ")
    toks = {t.strip(",;()") for t in s.split()}
    toks = {t for t in toks if len(t) >= 2 and t != "\\"}
    # also keep file basenames of paths
    toks |= {re.split(r"[\\/]", t)[-1] for t in toks if ("\\" in t or "/" in t) and len(t) > 3}
    return {t for t in toks if t}


def operator_commands(adversary_view: str) -> list:
    """Commands the operator issued, from Empire/Covenant/cmd/PowerShell logs."""
    cmds = []
    for raw in (adversary_view or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m = re.match(r"^\((?:Empire|wardog|[\w\s:/\-\.]+)\)\s*>\s*(.+)$", line)   # Empire / Covenant prompt
        if m:
            c = m.group(1).strip()
            c = re.sub(r"^(shell|shellcmd|shellcommand|run)\s+", "", c, flags=re.I)
            mc = re.search(r"/shellcommand:\s*\"?(.+?)\"?$", c, re.I)
            if mc:
                c = mc.group(1)
            if re.match(r"^(interact|agents|usemodule|set|execute|info|back|listeners|main|"
                        r"scriptimport|uselistener|usestager|options|help|kill|sleep|rename)\b", c, re.I):
                continue
            cmds.append(c)
            continue
        m = re.match(r"^(?:PS\s+[^>]*|[A-Za-z]:\\[^>]*)>\s*(.+)$", line)             # PS / cmd prompt
        if m:
            cmds.append(m.group(1).strip())
            continue
        if re.match(r"^[\w.\\:\-]+(\.exe)?\s+[/\-\\]", line, re.I) or re.match(
                r"^[\w\\:.\-]+\.(exe|bat|cmd|ps1)\b", line, re.I):                    # raw command line
            cmds.append(line)
    return [c for c in cmds if len(c) > 3]


def agent_pids(adversary_view: str) -> set:
    """(host, pid, process image stem) of Empire agents from the 'Active agents' table."""
    out = set()
    for line in (adversary_view or "").splitlines():
        m = re.match(r"^\s*\w{8}\s+\w+\s+[\d.]+\s+(\S+)\s+\*?\S+\s+(\S+)\s+(\d+)\s", line)
        if m:
            out.add((m.group(1).upper(), int(m.group(3)), m.group(2).lower()))
    return out


def load_metadata(meta_dir) -> dict:
    """dataset name (zip stem) -> metadata dict, for Windows host datasets."""
    out = {}
    for f in Path(meta_dir).glob("*.yaml"):
        y = yaml.safe_load(f.read_text())
        for fl in y.get("files") or []:
            if str(fl.get("type", "")).lower() == "host" and "/windows/" in fl.get("link", ""):
                out[Path(fl["link"]).stem] = y
    return out


def unit_is_malicious(g, ops_tokens: list, agents: set) -> tuple:
    """Return (label, reason) for one execution unit graph."""
    # an agent match needs host, PID *and* process image (PIDs are reused, e.g. after a reboot)
    for n in g.nodes:
        a = g.nodes[n]
        host = str(a.get("host", "")).split(".")[0].upper()
        stem = str(a.get("comm", "")).lower().removesuffix(".exe")
        if not a.get("context") and (host, a.get("pid"), stem) in agents:
            return True, "agent process"
        if a.get("context") and (host, a.get("parent_pid"), stem) in agents:
            return True, "child of agent"
    for n in g.nodes:
        a = g.nodes[n]
        if a.get("context"):
            continue
        pt = _tokens(a.get("cmdline", ""))
        if len(pt) < 2:
            continue
        for ot in ops_tokens:
            shared = pt & ot
            if len(shared) >= 2 and (shared - GENERIC) and len(shared) >= 0.6 * min(len(pt), len(ot)):
                return True, "operator command"
    return False, ""


# ---------------------------------------------------------------------------
# Manual review. The automatic rules above miss attacker activity that the
# adversary view does not spell out as a command (dropped payloads launched by
# double-click, web-shell children, remotely-triggered hosts such as
# wsmprovhost or DCOM-launched Excel). Every non-routine unit labelled benign
# was reviewed by hand against the dataset's title and description, without
# looking at detector output; the units below are attacker activity.
# (dataset, regex on the unit's process chain)
MANUAL_MALICIOUS = [
    ("auditpol_system_user_auditpolicy_modification", r"payload\.exe"),
    ("cmd_discover_iexplorer_version_registry", r"^cmd\.exe > reg\.exe"),
    ("cmd_lsass_memory_dumpert_syscalls", r"outflank-dumpert"),
    ("cmd_netsh_fw_mod_open_ports", r"^cmd\.exe > netsh\.exe"),
    ("cmd_psh_stop_netprofm_eventlog_after_reboot", r"payload\.exe"),
    ("cmd_psh_stop_netprofm_eventlog_before_reboot", r"payload\.exe"),
    ("cmd_service_mod_fax", r"^(cmd\.exe > sc\.exe|services\.exe > powershell\.exe)"),
    ("covenant_dcom_executeexcel4macro_allowed", r"^svchost\.exe > excel\.exe"),
    ("covenant_dcom_registerxll", r"^svchost\.exe > excel\.exe"),
    ("covenant_psremoting_command", r"^svchost\.exe > wsmprovhost\.exe"),
    ("covenant_wmi_remote_event_subscription_ActiveScriptEventConsumers", r"(movewmi\.exe|^svchost\.exe > scrcons\.exe)"),
    ("empire_mimikatz_lsadump_patch", r"^powershell\.exe > whoami\.exe"),
    ("empire_ninjacopy_dumping_ntds_dit_file", r"launcher\.exe"),
    ("empire_psexec_dcerpc_tcp_svcctl", r"^services\.exe > cmd\.exe > powershell\.exe"),
    ("empire_psremoting_stager", r"^svchost\.exe > wsmprovhost\.exe > powershell\.exe"),
    ("empire_smbexec_dcerpc_smb_svcctl", r"^services\.exe > cmd\.exe > cmd\.exe"),
    ("proxylogon_ssrf_rce_poc", r"^w3wp\.exe > (cmd|cvtres)\.exe"),
    ("psh_disable_eventlog_service_startuptype_modification", r"payload\.exe"),
    ("psh_metasploit_stop_netprofm_eventlog_after_reboot", r"payload\.exe"),
    ("psh_metasploit_stop_netprofm_eventlog_before_reboot", r"payload\.exe"),
    ("psh_stop_event_logging_controlset001_minint_key", r"payload\.exe"),
    ("psh_stop_event_logging_controlset_minint_key", r"payload\.exe"),
    ("purplesharp_ad_playbook_I", r"^svchost\.exe > wsmprovhost\.exe > powershell\.exe"),
    ("reg_disable_eventlog_service_startuptype_modification_via_registry", r"payload\.exe"),
    ("reg_meterpreter_process_commandline_logging_disabled", r"payload\.exe"),
    ("reg_stop_event_logging_controlset001_minint_key", r"payload\.exe"),
    ("reg_stop_event_logging_controlset_minint_key", r"payload\.exe"),
    ("schtask_modification", r"^explorer\.exe > powershell\.exe"),
    # second review pass: the first pass skipped every unit rooted at
    # svchost > wmiprvse as routine; reviewing all benign units with a shell or
    # LotL binary below the root found three WMI lateral-movement units.
    ("covenant_wmi_wbemcomn_dll_hijack", r"^svchost\.exe > wmiprvse\.exe > notepad\.exe"),
    ("empire_msbuild_dcerpc_wmi_smb", r"^svchost\.exe > wmiprvse\.exe > cmd\.exe"),
    ("empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod", r"^svchost\.exe > wmiprvse\.exe > powershell\.exe"),
]


def manual_label(dataset: str, chain: str) -> bool:
    return any(dataset == d and re.search(rx, chain) for d, rx in MANUAL_MALICIOUS)

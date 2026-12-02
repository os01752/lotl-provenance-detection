#!/bin/bash
# capture_all.sh (v3) - collect the expanded IT 7178 Linux dataset.
#
#   41 activity templates x ROUNDS rounds (default 10) = 410 captures
#     24 benign administrative templates, 12 of them "hard negatives" that use
#        the same binaries as the attacks (crontab, chmod, curl, base64, python, sh)
#     17 emulated Living-off-the-Land templates mapped to MITRE ATT&CK
#   Every round changes the parameters (payload command, file names, paths,
#   encodings, permissions, schedules), so each capture is a separate real
#   execution, not a copy. Captures are named <template>_r<round>.log.
#
# Safety: payloads only run id / whoami / uname / hostname / date, every file
# lives in /tmp or $HOME and is deleted, and the user's crontab and ~/.bashrc
# are backed up first and restored at the end (also on Ctrl+C).
#
# usage (inside the VM, from ~/lotl):   ./capture_all.sh                         (rounds 1-10)
#                                       ROUNDS=5 ./capture_all.sh                (rounds 1-5)
#                                       FIRST_ROUND=6 ROUNDS=10 ./capture_all.sh (add rounds 6-10
#                                                                                 to an earlier run)
set -u
cd "$(dirname "$0")"
ROUNDS=${ROUNDS:-10}
FIRST_ROUND=${FIRST_ROUND:-1}
OUTDIR=${OUTDIR:-captures_v3}
mkdir -p "$OUTDIR"

# --- preflight -------------------------------------------------------------
sudo -v || exit 1
sudo auditctl -l | grep -q lotl_exec || { echo "ERROR: audit rule lotl_exec is not loaded (sudo augenrules --load)"; exit 1; }
for t in xxd openssl python3 curl crontab rev base64; do
  command -v "$t" >/dev/null || MISSING="${MISSING:-} $t"
done
if [ -n "${MISSING:-}" ]; then
  echo "installing missing tools:${MISSING}"
  pkgs=""; for t in $MISSING; do case $t in xxd) pkgs="$pkgs xxd";; crontab) pkgs="$pkgs cron";; *) pkgs="$pkgs $t";; esac; done
  [ -n "$pkgs" ] && sudo apt-get install -y $pkgs >/dev/null 2>&1
fi
# keep sudo alive for the whole run
( while true; do sudo -n true; sleep 50; done ) 2>/dev/null & KEEPALIVE=$!

# --- safety backups --------------------------------------------------------
crontab -l > "$HOME/.lotl_crontab.bak" 2>/dev/null || : > "$HOME/.lotl_crontab.bak"
cp "$HOME/.bashrc" "$HOME/.lotl_bashrc.bak"
restore() {
  kill "$KEEPALIVE" 2>/dev/null
  if [ -s "$HOME/.lotl_crontab.bak" ]; then crontab "$HOME/.lotl_crontab.bak"; else crontab -r 2>/dev/null; fi
  cp "$HOME/.lotl_bashrc.bak" "$HOME/.bashrc"
  rm -f "$HOME/.lotl_crontab.bak" "$HOME/.lotl_bashrc.bak"
  echo "[restore] crontab and ~/.bashrc restored"
}
trap restore EXIT
trap 'exit 130' INT TERM

# --- capture one activity --------------------------------------------------
# NOTE: ausearch reads events from stdin whenever stdin is not a terminal, so
# --input-logs (and stdin from /dev/null) is required inside a script.
N_OK=0; N_EMPTY=0
run() {   # run <label> <command string>
  local label=$1 cmd=$2 start n
  start=$(date +%H:%M:%S); sleep 1
  bash -c "$cmd" </dev/null >/dev/null 2>&1
  sleep 1
  sudo ausearch --input-logs -k lotl_exec -ts "$start" --raw > "$OUTDIR/$label.log" 2>/dev/null </dev/null
  n=$(grep -c '^type=SYSCALL' "$OUTDIR/$label.log")
  if [ "$n" -gt 0 ]; then N_OK=$((N_OK+1)); else N_EMPTY=$((N_EMPTY+1)); fi
  printf '%-52s %4s execs\n' "$label" "$n"
  if [ "$N_OK" -eq 0 ] && [ "$N_EMPTY" -ge 3 ]; then
    echo "ERROR: the first 3 captures are empty - stopping. Send a screenshot."; exit 1
  fi
}

PAYLOADS=("id" "whoami" "uname -a" "hostname" "id; date" "uname -r" "id -un" "date; hostname" "uptime" "whoami; id -g")
FILES=("/etc/os-release" "/etc/hostname" "/etc/hosts" "/etc/issue" "/etc/timezone" "/etc/shells" "/etc/fstab" "/etc/environment" "/etc/host.conf" "/etc/nsswitch.conf")
MODES=(755 750 700 744 711 755 705 754 715 745)

for r in $(seq "$FIRST_ROUND" "$ROUNDS"); do
  i=$(( (r-1) % 10 ))
  P=${PAYLOADS[$i]}; F=${FILES[$i]}; M=${MODES[$i]}
  N=$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')          # random tag
  B64=$(printf '%s' "$P" | base64 | tr -d '\n')
  HEX=$(printf '%s' "$P" | od -An -tx1 | tr -d ' \n')
  REV=$(printf '%s' "$P" | rev)
  OCT=$(printf '%s' "$P" | od -An -to1 | tr -s ' ' | sed 's/ /\\/g')
  echo "== round $r/$ROUNDS  (payload: $P) =="

  # ---------------- benign administration ----------------
  run benign_disk_usage_r$r        "df -h; du -sh /var/log 2>/dev/null; free -m"
  run benign_proc_monitor_r$r      "top -bn1 | head -$((10+r)); ps -eo pid,comm,%cpu --sort=-%cpu | head -$((5+r))"
  run benign_service_status_r$r    "systemctl status ssh --no-pager | head -5; systemctl list-units --type=service --no-pager | head -$((5+r))"
  run benign_log_grep_r$r          "grep -i error /var/log/syslog 2>/dev/null | tail -$r; journalctl -p err -n $((5*r)) --no-pager"
  run benign_find_logs_r$r         "find /var/log -name '*.log' -mtime -$r 2>/dev/null | head"
  run benign_backup_tar_r$r        "tar -czf $HOME/bk_$N.tar.gz /etc/hostname /etc/hosts 2>/dev/null; ls -lh $HOME/bk_$N.tar.gz; rm -f $HOME/bk_$N.tar.gz"
  run benign_pkg_policy_r$r        "apt-cache policy openssh-server | head -5; dpkg -s coreutils | head -$((2+r))"
  run benign_net_diag_r$r          "ping -c 1 127.0.0.1; ss -s; ip route"
  run benign_user_audit_r$r        "last -n $((3+r)); lastlog 2>/dev/null | head -5; getent group sudo"
  run benign_file_perms_r$r        "ls -la /etc/ssh/ | head; stat $F; chmod 644 $HOME/.profile"
  run benign_archive_logs_r$r      "cp $F $HOME/a_$N.txt; gzip -f $HOME/a_$N.txt; gunzip -f $HOME/a_$N.txt.gz; rm -f $HOME/a_$N.txt"
  run benign_uptime_report_r$r     "uptime; who; hostnamectl 2>/dev/null | head -$((3+r))"

  # ---------------- benign hard negatives (same tools as the attacks) ----------------
  run benign_hard_crontab_list_r$r      "crontab -l 2>/dev/null; cat /etc/crontab"
  run benign_hard_chmod_script_r$r      "printf '#!/bin/sh\necho report $N\n' > $HOME/report_$N.sh; chmod $M $HOME/report_$N.sh; $HOME/report_$N.sh; rm -f $HOME/report_$N.sh"
  run benign_hard_curl_download_r$r     "curl -s file://$F -o $HOME/dl_$N.txt; head -3 $HOME/dl_$N.txt; rm -f $HOME/dl_$N.txt"
  run benign_hard_base64_encode_r$r     "base64 $F; echo 'config backup $N' | base64"
  run benign_hard_base64_decode_file_r$r "echo $(printf 'note %s\n' "$N" | base64) | base64 -d > $HOME/dec_$N.txt; cat $HOME/dec_$N.txt; rm -f $HOME/dec_$N.txt"
  run benign_hard_python_script_r$r     "python3 -c 'import platform; print(platform.platform())'; python3 -c 'print(sum(range($((10*r)))))'"
  run benign_hard_python_subprocess_r$r "python3 -c 'import subprocess; print(subprocess.check_output([\"uptime\"]).decode())'"
  run benign_hard_sh_script_r$r         "printf 'df -h\nuptime\n' > $HOME/check_$N.sh; sh $HOME/check_$N.sh; rm -f $HOME/check_$N.sh"
  run benign_hard_tmp_work_r$r          "mkdir -p /tmp/build_$N; echo data > /tmp/build_$N/out.txt; wc -l /tmp/build_$N/out.txt; rm -rf /tmp/build_$N"
  run benign_hard_nested_shell_r$r      "bash -c 'for i in \$(seq 1 $((2+r))); do echo \$i; done'; sh -c 'date; uptime'"
  run benign_hard_sed_awk_r$r           "awk -F: '\$3>=1000{print \$1}' /etc/passwd; sed -n '1,$((2+r))p' /etc/hosts"
  run benign_hard_hidden_config_read_r$r "head -$((2+r)) $HOME/.profile; ls -la $HOME | head"

  # ---------------- emulated LotL techniques (MITRE ATT&CK) ----------------
  run lotl_T1140_b64decode_sh_r$r          "echo $B64 | base64 --decode | sh"
  run lotl_T1027_hex_xxd_bash_r$r          "echo $HEX | xxd -r -p | bash"
  run lotl_T1027_rev_bash_r$r              "echo '$REV' | rev | bash"
  run lotl_T1027_printf_octal_bash_r$r     "printf '$OCT' | bash"
  run lotl_T1140_openssl_b64_bash_r$r      "echo $B64 | openssl base64 -d | bash"
  run lotl_T1140_b64_file_exec_r$r         "echo $B64 > /tmp/.e$N; base64 -d /tmp/.e$N > /tmp/.s$N.sh; sh /tmp/.s$N.sh; rm -f /tmp/.e$N /tmp/.s$N.sh"
  run lotl_T1105_curl_hidden_exec_r$r      "printf '#!/bin/sh\n$P\n' > /tmp/src_$N; curl -s file:///tmp/src_$N -o /tmp/.u$N.sh; chmod +x /tmp/.u$N.sh; /tmp/.u$N.sh; rm -f /tmp/src_$N /tmp/.u$N.sh"
  run lotl_T1105_python_download_exec_r$r  "printf '$P\n' > /tmp/srcp_$N; python3 -c \"import urllib.request as u; open('/tmp/.p$N','wb').write(u.urlopen('file:///tmp/srcp_$N').read())\"; sh /tmp/.p$N; rm -f /tmp/srcp_$N /tmp/.p$N"
  run lotl_T1059.006_python_os_system_r$r  "python3 -c 'import os; os.system(\"$P\")'"
  run lotl_T1059.006_python_subprocess_sh_r$r "python3 -c 'import subprocess; subprocess.run([\"/bin/sh\",\"-c\",\"$P\"])'"
  run lotl_T1053.003_cron_install_r$r      "echo '*/$((r+1)) * * * * /tmp/.u$N.sh' > /tmp/.c$N; crontab /tmp/.c$N; crontab -l; crontab -r; rm -f /tmp/.c$N"
  run lotl_T1546.004_bashrc_persist_r$r    "echo '/tmp/.u$N.sh &' >> $HOME/.bashrc; tail -1 $HOME/.bashrc; cp $HOME/.lotl_bashrc.bak $HOME/.bashrc"
  run lotl_T1036.005_masquerade_kworker_r$r "cp /bin/sh /tmp/.kworker$N; /tmp/.kworker$N -c '$P'; rm -f /tmp/.kworker$N"
  run lotl_T1070.003_history_clear_r$r     "unset HISTFILE; history -c; export HISTFILE=/dev/null; $P"
  run lotl_T1082_discovery_script_r$r      "printf 'whoami\nid\nuname -a\nhostname\ncat /etc/passwd\nps aux\n' > /tmp/.r$N.sh; sh /tmp/.r$N.sh > /dev/null; rm -f /tmp/.r$N.sh"
  run lotl_T1222.002_chmod_hidden_exec_r$r "printf '#!/bin/sh\n$P\n' > /tmp/.x$N; chmod 777 /tmp/.x$N; /tmp/.x$N; rm -f /tmp/.x$N"
  run lotl_T1564.001_hidden_dir_exec_r$r   "mkdir -p /tmp/.cache_$N; cp /bin/ls /tmp/.cache_$N/ls; /tmp/.cache_$N/ls /etc > /dev/null; rm -rf /tmp/.cache_$N"
done

echo "== done: $N_OK captures with data, $N_EMPTY empty, in $OUTDIR/ =="

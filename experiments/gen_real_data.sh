#!/usr/bin/env bash
# gen_real_data_zfs.sh - AutoSecure real-data generator (Proxmox ZFS edition)
#
# Clone-per-sample on ZFS: pct clone from a pristine parent snapshot,
# inject one world, collect, destroy. No scratch containers, no tar restores.
#
# Farm parents:
#   901 deb12-c01 minimal    (snapshot: pristine)
#   902 deb12-c02 server     (snapshot: pristine-profiled)
#   903 deb12-c03 desktop    (snapshot: pristine-profiled)
#   904 deb13-c01 minimal    (snapshot: pristine)
#   905 deb13-c02 server     (snapshot: pristine-profiled)
#   906 deb13-c03 desktop    (snapshot: pristine-profiled)
#
# Notable environment facts baked in:
#   - fail2ban starts late on container first boot (network-online ordering);
#     harvest warms it up and settles before collecting
#   - nohup does NOT reliably survive pct exec scope; listeners use systemd-run
#   - M10/M15 are port-signal stand-ins (no telnetd/snmpd in the air gap)
#   - M05 plants in /tmp and /var/tmp (the collector scans only those roots)
#   - M14 excluded: unattended-upgrades not installable offline
#
# Usage:
#   REPLICAS=1 ./gen_real_data_zfs.sh /root/real_dryrun
#
set -euo pipefail

REPLICAS="${REPLICAS:-2}"
START_VMID="${START_VMID:-9200}"
OUT="${1:-./real_out}"

declare -A WORLD_POOL=(
  [M01]="902 905 901 904"
  [M02]="902 905 901 904"
  [M03]="902 905 901 904"
  [M04]="901 902 904 905"
  [M05]="901 903 904 906"
  [M06]="902 903 905 906"
  [M07]="902 903 905 906"
  [M08]="901 902 904 905"
  [M09]="901 904 902 905"
  [M10]="903 906 902 905"
  [M11]="901 903 904 906"
  [M12]="901 902 904 905"
  [M13]="902 905 901 904"
  [M15]="903 906 905 902"
)
CLEAN_POOL="901 902 903 904 905 906"

WORLDS=(M01 M02 M03 M04 M05 M06 M07 M08 M09 M10 M11 M12 M13 M15 CLEAN)

snapshot_of() {
  case $1 in
    902|903|905|906) echo pristine-profiled;;
    *) echo pristine;;
  esac
}

die() { echo "ERROR: $*" >&2; exit 1; }

inject() {
  local vmid=$1 world=$2
  case "$world" in
    M01)  # ssh PermitRootLogin yes
      pct exec "$vmid" -- sed -i \
        's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
      ;;
    M02)  # ssh PasswordAuthentication yes
      pct exec "$vmid" -- sed -i \
        's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
      ;;
    M03)  # ssh PermitEmptyPasswords yes
      pct exec "$vmid" -- sed -i \
        's/^#\?PermitEmptyPasswords.*/PermitEmptyPasswords yes/' /etc/ssh/sshd_config
      ;;
    M04)  # shadow world/group writable (synth semantics: 666)
      pct exec "$vmid" -- chmod 666 /etc/shadow
      ;;
    M05)  # world-writable dirs, no sticky bit, inside scanned roots /tmp,/var/tmp
      pct exec "$vmid" -- bash -c \
        'mkdir -p /tmp/.share /var/tmp/inbox && chmod a+w /tmp/.share /var/tmp/inbox'
      ;;
    M06)  # account with empty password
      pct exec "$vmid" -- bash -c \
        'useradd -m victim01 2>/dev/null || true; passwd -d victim01'
      ;;
    M07)  # sudoers NOPASSWD entry
      pct exec "$vmid" -- bash -c \
        'id victim01 >/dev/null 2>&1 || useradd -m victim01; \
         echo "victim01 ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/victim01 \
         && chmod 440 /etc/sudoers.d/victim01'
      ;;
    M08)  # weak password policy
      pct exec "$vmid" -- sed -i -e \
        's/^#\?\(PASS_MIN_LEN\).*/\1 0/' -e 's/^#\?\(PASS_MAX_DAYS\).*/\1 99999/' \
        /etc/login.defs
      ;;
    M09)  # firewall disabled (absent/disabled ufw/nft/iptables)
      pct exec "$vmid" -- bash -c \
        'systemctl disable --now ufw 2>/dev/null || true; \
         systemctl disable --now nftables 2>/dev/null || true; \
         iptables -F 2>/dev/null || true'
      ;;
    M10)  # TCP listener on 23 (port signal; no telnetd in air gap)
      pct exec "$vmid" -- systemd-run --collect --unit=as-l23 \
        python3 -c 'import socket,time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 23)); s.listen(5)
time.sleep(1800)'
      ;;
    M11)  # extra SUID binaries (synth bumps a counter; real files added)
      pct exec "$vmid" -- bash -c \
        'cp /bin/sleep /tmp/.xs1 && chmod u+s /tmp/.xs1; \
         cp /bin/cat  /tmp/.xs2 && chmod u+s /tmp/.xs2'
      ;;
    M12)  # world-writable /etc files (synth: 2)
      pct exec "$vmid" -- bash -c \
        'chmod 666 /etc/hosts /etc/motd'
      ;;
    M13)  # extra UID-0 account
      pct exec "$vmid" -- bash -c \
        'useradd -o -u 0 -g 0 -m backdoor01 2>/dev/null || true'
      ;;
    M15)  # UDP listener on 161 (snmp checks TCP or UDP; snmpd absent in air gap)
      pct exec "$vmid" -- systemd-run --collect --unit=as-l161 \
        python3 -c 'import socket,time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 161))
time.sleep(1800)'
      ;;
    CLEAN)
      : ;;
    *) die "world $world not implemented" ;;
  esac
}

parent_for() {
  local world=$1 idx=$2
  local pool
  if [ "$world" = "CLEAN" ]; then
    pool="$CLEAN_POOL"
  else
    pool="${WORLD_POOL[$world]}"
  fi
  echo $pool | cut -d" " -f$(( (idx % $(echo $pool | wc -w)) + 1 ))
}

wait_ready() {
  local vmid=$1 i
  for i in $(seq 1 30); do
    pct exec "$vmid" -- true 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

harvest_one() {
  local world=$1 replica=$2 parent=$3 vmid=$4
  local dir="$OUT/$world"
  mkdir -p "$dir"

  pct clone "$parent" "$vmid" \
    --hostname "as-${world,,}-${replica}" \
    --snapname "$(snapshot_of "$parent")" \
    || die "clone of $parent failed for $world"
  pct start "$vmid" >/dev/null
  wait_ready "$vmid" || { pct stop "$vmid" 2>/dev/null; pct destroy "$vmid" --purge; die "CT $vmid never ready"; }

  # settle: let the clone finish booting; force profile services to steady
  # state (fail2ban starts late on first container boot due to network-online
  # ordering). A real server sampled at steady state has fail2ban running;
  # this makes that deterministic instead of race-dependent.
  sleep 10
  pct exec "$vmid" -- bash -c 'systemctl start fail2ban >/dev/null 2>&1 || true'
  sleep 2

  inject "$vmid" "$world"
  sleep 3   # let writes and listener binds settle

  local lbl="vulnerable"
  [ "$world" = "CLEAN" ] && lbl="clean"
  local extra=""
  [ "$world" != "CLEAN" ] && extra="--inject $world"

  local outp="/root/snaps_run"
  pct exec "$vmid" -- bash -c "rm -rf $outp && mkdir -p $outp && cd /root/collector && python3 collect.py --host-id as-${world,,}-${replica} --tag ${world,,}-r${replica} --label $lbl $extra --out $outp" \
    || { pct stop "$vmid" 2>/dev/null; pct destroy "$vmid" --purge; die "collect failed for $world rep$replica"; }

  local snap
  snap=$(pct exec "$vmid" -- bash -c "ls $outp")
  pct pull "$vmid" "$outp/$snap" "$dir/rep${replica}.json"

  pct stop "$vmid"
  pct destroy "$vmid" --purge
  echo "  ok: $world rep$replica (parent $parent) -> $dir/rep${replica}.json"
}

main() {
  mkdir -p "$OUT"
  : > "$OUT/manifest.csv"
  echo "world,replica,parent,host_id,label,file" > "$OUT/manifest.csv"

  local vmid=$START_VMID label parent
  for world in "${WORLDS[@]}"; do
    for r in $(seq 1 "$REPLICAS"); do
      parent=$(parent_for "$world" "$r")
      if [ "$world" = "CLEAN" ]; then label="clean"; else label="vulnerable"; fi
      echo "$world,$r,$parent,as-${world,,}-${r},$label,$world/rep${r}.json" \
        >> "$OUT/manifest.csv"
      harvest_one "$world" "$r" "$parent" "$vmid"
      vmid=$((vmid + 1))
    done
  done
  echo "Done. $(( $(wc -l < "$OUT/manifest.csv") - 1 )) samples in $OUT"
}

main "$@"


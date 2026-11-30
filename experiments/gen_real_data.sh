#!/usr/bin/env bash
# gen_real_data.sh - AutoSecure real-data generator (Proxmox, dir-storage edition)
#
# Adapted for HWHS-001: dir-backed storage forbids pct clone, so per-sample
# isolation is achieved by wiping and restoring a scratch container from the
# six pristine tar captures (pristine-901..906.tar.gz), each of which embeds
# the collector suite.
#
# Usage:
#   PRISTINE_DIR=/root REPLICAS=2 ./gen_real_data.sh /mnt/usb/real_out
#
set -euo pipefail

PRISTINE_DIR="${PRISTINE_DIR:-/root}"
REPLICAS="${REPLICAS:-2}"
SCRATCH_VMID="${SCRATCH_VMID:-9100}"
MOUNT_BASE="${MOUNT_BASE:-/mnt/ctgen}"
OUT="${1:-./real_out}"

# Parents: 901/904 minimal, 902/905 server, 903/906 desktop-adjacent (deb12/deb13)
PARENTS_ALL=(901 902 903 904 905 906)
CLEAN_PARENTS=(901 902 903 904 905 906)
VULN_PARENT_POOL=(902 905 903 906 901 904)   # rotate vuln worlds across personalities

# Worlds matching synth_dataset.py misconfig-world keys (M13/M14/M15 added:
# they exist in the synth EFFECTS map; see caveats in NOTES section below).
WORLDS=(M01 M02 M03 M04 M05 M06 M07 M08 M09 M10 M11 M12 M13 M15 CLEAN)

CT_TPL12="/var/lib/vz/template/cache/debian-12-standard_12.12-1_amd64.tar.zst"
CT_TPL13="/var/lib/vz/template/cache/debian-13-standard_13.1-2_amd64.tar.zst"
SCRATCH_TPL12="$CT_TPL12"   # scratch is always rebuilt from template then restored
NET="name=eth0,bridge=vmbr0,ip=dhcp"

die() { echo "ERROR: $*" >&2; exit 1; }

require_files() {
  for f in "$PRISTINE_DIR"/pristine-{901,902,903,904,905,906}.tar.gz; do
    [ -f "$f" ] || die "missing pristine capture: $f"
  done
}

disk_of() { echo "/var/lib/vz/images/$1/vm-$1-disk-0.raw"; }

scratch_create() {
  pct destroy "$SCRATCH_VMID" --purge >/dev/null 2>&1 || true
  pct create "$SCRATCH_VMID" "$SCRATCH_TPL12" \
    --hostname scratch-gen --cores 2 --memory 1024 --swap 512 \
    --net0 "$NET" --rootfs local:8 --unprivileged 1
}

scratch_restore() {
  local parent=$1
  pct stop "$SCRATCH_VMID" >/dev/null 2>&1 || true
  mkdir -p "$MOUNT_BASE"
  mount -o loop,rw "$(disk_of "$SCRATCH_VMID")" "$MOUNT_BASE" \
    || die "loop-mount rw failed for scratch"
  rm -rf "$MOUNT_BASE"/* "$MOUNT_BASE"/.[!.]* 2>/dev/null || true
  tar xzf "$PRISTINE_DIR/pristine-$parent.tar.gz" -C "$MOUNT_BASE"
  umount "$MOUNT_BASE"
}

inject() {
  local world=$1
  case "$world" in
    M01)  # ssh PermitRootLogin yes (synth: raw ssh.permit_root_login="yes")
      pct exec "$SCRATCH_VMID" -- sed -i \
        's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
      ;;
    M02)  # ssh PasswordAuthentication yes
      pct exec "$SCRATCH_VMID" -- sed -i \
        's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
      ;;
    M03)  # ssh PermitEmptyPasswords yes
      pct exec "$SCRATCH_VMID" -- sed -i \
        's/^#\?PermitEmptyPasswords.*/PermitEmptyPasswords yes/' /etc/ssh/sshd_config
      ;;
    M04)  # shadow group- and world-writable (synth raw: shadow_permissions 666)
      pct exec "$SCRATCH_VMID" -- chmod 666 /etc/shadow
      ;;
    M05)  # two world-writable dirs, no sticky bit
      pct exec "$SCRATCH_VMID" -- bash -c \
        'mkdir -p /opt/share /srv/inbox && chmod -R a+w /opt/share /srv/inbox'
      ;;
    M06)  # account with empty password
      pct exec "$SCRATCH_VMID" -- bash -c \
        'useradd -m victim01 2>/dev/null || true; passwd -d victim01'
      ;;
    M07)  # sudoers NOPASSWD entry for the victim account
      pct exec "$SCRATCH_VMID" -- bash -c \
        'id victim01 >/dev/null 2>&1 || useradd -m victim01; \
         echo "victim01 ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/victim01 && chmod 440 /etc/sudoers.d/victim01'
      ;;
    M08)  # weak password policy in login.defs
      pct exec "$SCRATCH_VMID" -- sed -i -e \
        's/^#\?\(PASS_MIN_LEN\).*/\1 0/' -e 's/^#\?\(PASS_MAX_DAYS\).*/\1 99999/' \
        /etc/login.defs
      ;;
    M09)  # firewall disabled (absent ufw/nft counts; see NOTES)
      pct exec "$SCRATCH_VMID" -- bash -c \
        'systemctl disable --now ufw 2>/dev/null || true; \
         systemctl disable --now nftables 2>/dev/null || true; \
         iptables -F 2>/dev/null || true'
      ;;
    M10)  # telnet listener on 23 (caveat: no inetutils-telnetd in air gap)
      pct exec "$SCRATCH_VMID" -- bash -c \
        'if command -v in.telnetd >/dev/null; then \
           systemctl start telnet.socket 2>/dev/null || in.telnetd; \
         else \
           python3 -c "
import socket, threading, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 23)); s.listen(5)
def serve():
    while True:
        try: c, _ = s.accept(); c.close()
        except OSError: return
threading.Thread(target=serve, daemon=True).start()" & \
         fi'
      ;;
    M11)  # extra SUID binaries (synth bumps a counter; we add real ones)
      pct exec "$SCRATCH_VMID" -- bash -c \
        'cp /bin/sleep /tmp/.xs1 && chmod u+s /tmp/.xs1; \
         cp /bin/cat /tmp/.xs2 && chmod u+s /tmp/.xs2'
      ;;
    M12)  # world-writable /etc files (synth: 2)
      pct exec "$SCRATCH_VMID" -- bash -c \
        'chmod 666 /etc/hosts /etc/motd'
      ;;
    M13)  # extra UID-0 account
      pct exec "$SCRATCH_VMID" -- bash -c \
        'useradd -o -u 0 -g 0 -m backdoor01 2>/dev/null || true'
      ;;
    M15)  # SNMP listener on 161 (python fallback, see NOTES)
      pct exec "$SCRATCH_VMID" -- bash -c \
        'if command -v snmpd >/dev/null; then systemctl start snmpd; else \
           python3 -c "
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"0.0.0.0\", 161)); s.listen(5)
def serve():
    while True:
        try: c,_ = s.accept(); c.close()
        except OSError: return
threading.Thread(target=serve, daemon=True).start()" & \
         fi'
      ;;
    CLEAN)
      :
      ;;
    *) die "world $world not implemented" ;;
  esac
}

wait_ready() {
  local i
  for i in $(seq 1 30); do
    pct exec "$SCRATCH_VMID" -- true 2>/dev/null && return 0
    sleep 1
  done
  die "scratch CT never became exec-ready"
}

parent_for() {
  # clean worlds rotate across all six parents; vuln worlds draw from the pool
  echo "$1"
}

next_clean_parent() {
  local idx=${CLEAN_CURSOR:-0}
  echo "${CLEAN_PARENTS[$((idx % ${#CLEAN_PARENTS[@]}))]}"
  CLEAN_CURSOR=$((idx + 1))
}

# - collector entry in pristine tar layout: /root/collector/collect.py
COLLECT_REL="root/collector/collect.py"

harvest_one() {
  local world=$1 replica=$2 parent=$3
  local dir="$OUT/$world"
  mkdir -p "$dir"

  scratch_restore "$parent"
  pct start "$SCRATCH_VMID"
  wait_ready

  inject "$world"
  sleep 1  # let writes settle

  pct exec "$SCRATCH_VMID" -- bash -c \
    "python3 /$COLLECT_REL --host-id as-${world}-${replica} --tag ${world,,}-r${replica} --out /root/snaps"

  local snap
  snap=$(pct exec "$SCRATCH_VMID" -- bash -c 'ls /root/snaps')
  pct pull "$SCRATCH_VMID" "/root/snaps/$snap" "$dir/rep${replica}.json"

  echo "  ok: $world/rep${replica} (parent $parent) -> $dir/rep${replica}.json"
}

main() {
  require_files
  mkdir -p "$OUT" "$MOUNT_BASE"
  : > "$OUT/manifest.csv"
  echo "world,replica,parent,host_id,label,file" > "$OUT/manifest.csv"

  scratch_create

  # predefine rotation indices
  VULN_IDX=0
  CLEAN_CURSOR=0

  local label parent
  for world in "${WORLDS[@]}"; do
    for r in $(seq 1 "$REPLICAS"); do
      if [ "$world" = "CLEAN" ]; then
        parent=$(next_clean_parent); label="clean"
      else
        parent=${VULN_PARENT_POOL[$((VULN_IDX % ${#VULN_PARENT_POOL[@]}))]}
        VULN_IDX=$((VULN_IDX + 1)); label="vulnerable"
      fi
      echo "$world,$r,$parent,as-${world}-${r},$label,$world/rep${r}.json" \
        >> "$OUT/manifest.csv"
      harvest_one "$world" "$r" "$parent"
    done
  done

  pct destroy "$SCRATCH_VMID" --purge || true
  echo "Done. Snapshots in $OUT"
}

main "$@"


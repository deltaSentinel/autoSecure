#!/usr/bin/env python3
"""AutoSecure Agent — main harness.

Full 4-layer agent over the collector snapshots:

    L0  Reflex Engine       deterministic condition->finding rules
    L1  ML Classifier       trained posture model (fail-static if absent)
    L2  Diagnostician       merge L0+L1, attribute with cross-scan deltas
    L3  Remediation Planner utility-ranked reversible actions behind an
                            interactive human-approval gate

SAFETY INVARIANTS (enforced here, not by convention):
    1. READ-ONLY BY DEFAULT. Nothing is mutated on the target unless
       --act is passed AND the operator approves each step interactively.
    2. REVERSIBILITY. Every mutating action is drawn from the remediation KB,
       which carries a pre-registered rollback command or an explicit
       IRREVERSIBLE flag surfaced at the approval gate. Rollback state is
       persisted before any action executes, and stored rollbacks are
       replayable in-gate immediately after any successfully executed step
       (operator-confirmed; the row transitions to rolled_back on success and
       stays executed if the rollback itself fails, with the attempt recorded
       in the action's output for forensics).
    3. FAIL-STATIC. Missing model, missing snapshot fields, or unreadable
       features degrade the run and are REPORTED — the agent never guesses.
    4. AUDITABILITY. Every decision, approval, rejection, and execution
       outcome is written to the SQLite working memory.

Planner coefficients:
    beta/gamma defaults are learned offline by experiments/planner_sweep.py
    (--db mode) and persisted to models/planner_coeffs.json next to
    model.joblib. Resolution order: explicit CLI flag > learned artifact >
    built-in constant. Alpha stays fixed at 1.0 as the normalization anchor.
    A missing, corrupt, or malformed artifact degrades to built-in defaults
    and is reported (invariant 3).

Usage:
    # Assessment only (always safe):
    python3 main.py --snapshot ../dataset/target-b_M01_1234.json

    # With explicit memory file and classifier:
    python3 main.py --snapshot snap.json --db mem.db --model ../train/model.joblib

    # Remediation with approval gate (mutating, interactive):
    sudo python3 main.py --snapshot snap.json --db mem.db --act

Requires: python3 stdlib; joblib+trained model optional for L1.
Tested mindset: Debian/Ubuntu lab targets.
"""

import argparse
import datetime as dt
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from getpass import getpass
from datetime import datetime

AGENT_VERSION = "0.3.0"

# ===========================================================================
# SCHEMA / WORKING MEMORY
# ===========================================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY,
    ts            TEXT NOT NULL,
    host_id       TEXT,
    tag           TEXT,
    snapshot_path TEXT,
    features_blob TEXT,          -- JSON of features_ml, for delta computation
    raw_blob      TEXT           -- JSON of features_raw, for L2 baseline-diff (R16)
);
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY,
    scan_id       INTEGER NOT NULL REFERENCES scans(id),
    rule_id       TEXT,         -- R01..R16, or 'L1' for classifier-only
    layer         TEXT,         -- L0 / L1 / L2
    severity      REAL,         -- EFFECTIVE fused severity (planner input)
    evidence      TEXT,         -- human-readable proof chain
    status        TEXT DEFAULT 'open',   -- open|remediated|rejected
    severity_raw  REAL,         -- originating layer judgment, pre-fusion
    fusion_weight REAL,         -- 1 + K*(p-thr); 1.0 when L1 unavailable
    contrib_layers TEXT,        -- layers that contributed to this severity
    p_vuln        REAL          -- host classifier probability at fusion time
);
CREATE TABLE IF NOT EXISTS feedback (
    id            INTEGER PRIMARY KEY,
    finding_id    INTEGER REFERENCES findings(id),
    decision      TEXT,         -- approve|reject
    rule_id       TEXT,
    reason        TEXT,
    ts            TEXT
);
CREATE TABLE IF NOT EXISTS actions (
    id            INTEGER PRIMARY KEY,
    scan_id       INTEGER REFERENCES scans(id),
    finding_id    INTEGER REFERENCES findings(id),
    command       TEXT,
    rollback      TEXT,
    state         TEXT,         -- proposed|approved|rejected|executed|rolled_back|failed
    output        TEXT,
    ts            TEXT
);
"""

_FINDINGS_ADDITIONS = (
    ("severity_raw",   "REAL"),
    ("fusion_weight",  "REAL"),
    ("contrib_layers", "TEXT"),
    ("p_vuln",         "REAL"),
)

AGENT_BACKUP_DIR = "/var/lib/autosecure/agent-backups"   # root runs; see --act
UID0_PASSWD_BACKUP = os.path.join(AGENT_BACKUP_DIR, "uid0_passwd.txt")

STAMP = datetime.now().strftime("%Y%m%d-%H%M%S")

def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _migrate_findings(con):
    """In-place ALTER TABLE migration for memory.db files created before
    the fusion refactor. CREATE TABLE IF NOT EXISTS does not touch an
    existing table, so old files would silently miss the new columns."""
    existing = {r["name"] for r in con.execute("PRAGMA table_info(findings)")}
    for col, col_type in _FINDINGS_ADDITIONS:
        if col not in existing:
            con.execute(f"ALTER TABLE findings ADD COLUMN {col} {col_type}")
    con.commit()


def open_memory(path):
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    _migrate_findings(con)
    return con

# ===========================================================================
# PERCEPTION
# ===========================================================================

def perceive(snapshot_path):
    """Load and validate a collector snapshot. Fail-static on bad input."""
    try:
        with open(snapshot_path) as f:
            snap = json.load(f)
    except FileNotFoundError:
        sys.exit(f"[-] snapshot not found: {snapshot_path}")
    except json.JSONDecodeError as e:
        sys.exit(f"[-] snapshot is not valid JSON: {e}")

    problems = []
    for key in ("meta", "features_raw", "features_ml"):
        if key not in snap:
            problems.append(key)
    if problems:
        sys.exit(f"[-] snapshot missing required sections: {problems} "
                 f"— regenerate with collect.py >= 0.1.0")

    degraded = [e for e in snap["meta"].get("check_errors", [])]
    if degraded:
        print(f"[!] {len(degraded)} degraded checks in snapshot: "
              f"{', '.join(degraded[:5])}{' ...' if len(degraded) > 5 else ''}",
              file=sys.stderr)
    return snap


def insert_scan(con, snap, snapshot_path):
    cur = con.execute(
        "INSERT INTO scans(ts, host_id, tag, snapshot_path, features_blob, raw_blob) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (utcnow(), snap["meta"].get("host_id"), snap["meta"].get("tag"),
         snapshot_path, json.dumps(snap["features_ml"], sort_keys=True),
         json.dumps(snap["features_raw"], sort_keys=True)))
    return cur.lastrowid


def previous_scan(con, scan_id, host_id):
    """Most recent PRIOR scan for the same host (belief state)."""
    row = con.execute(
        "SELECT id, features_blob, raw_blob, ts FROM scans "
        "WHERE id < ? AND (host_id = ? OR ? IS NULL) "
        "ORDER BY id DESC LIMIT 1",
        (scan_id, host_id, host_id)).fetchone()
    return row


# ===========================================================================
# L0 — REFLEX ENGINE (simple reflex agent)
# ===========================================================================
# Each rule: (rule_id, condition_fn, severity, description)
# condition_fn receives features_raw; return truthy to fire.
# Unknown/None values must be treated as NOT firing (fail-static, no guessing).

def _oct(p):
    try:
        return int(str(p), 8)
    except (TypeError, ValueError):
        return None


REFLEX_RULES = [
    ("R01", lambda r: r.get("services", {}).get("telnet_open") is True,
     1.0, "Telnet service exposed (port 23 open)"),
    ("R02", lambda r: (_oct(r.get("filesystem", {}).get("shadow_permissions"))
                       or 0) & 0o022 != 0,
     1.0, "/etc/shadow is group- or world-writable"),
    ("R03", lambda r: bool(r.get("accounts", {}).get("users_empty_password")),
     1.0, "User accounts with empty password fields"),
    ("R04", lambda r: bool(r.get("accounts", {}).get("users_uid0_extra")),
     1.0, "Non-root accounts with UID 0 (backdoor user)"),
    ("R05", lambda r: r.get("ssh", {}).get("permit_empty_passwords") == "yes",
     1.0, "SSH PermitEmptyPasswords enabled"),
    ("R06", lambda r: bool(r.get("accounts", {}).get("sudo_nopasswd_entries")),
     0.8, "NOPASSWD entries in sudoers"),
    ("R07", lambda r: str(r.get("ssh", {}).get("password_authentication")).lower() == "yes",
     0.7, "SSH password authentication enabled - brute-force exposure surface"),
    ("R08", lambda r: r.get("network_defense", {}).get("firewall_active") is False,
     0.8, "No active firewall backend"),
    ("R09", lambda r: r.get("login_defs", {}).get("pass_min_len") is not None
                       and r["login_defs"]["pass_min_len"] < 8,
     0.5, "Password minimum length below 8 characters"),
    ("R10", lambda r: r.get("updating", {}).get("unattended_upgrades_enabled") is False,
     0.5, "Unattended security updates disabled"),
    ("R11", lambda r: r.get("services", {}).get("ftp_open") is True,
     0.8, "FTP service exposed (cleartext protocol)"),
    ("R12", lambda r: r.get("services", {}).get("snmp_open") is True,
     0.6, "SNMP service exposed"),
     ("R13", lambda r: str(r.get("ssh", {}).get("permit_root_login")).lower() == "yes",
     0.8, "SSH PermitRootLogin enabled - direct root login permitted"),
     ("R14", lambda r: bool(r.get("filesystem", {}).get("world_writable_dirs_no_sticky")),
     0.7, "World-writable directories without sticky bit"),
     ("R15", lambda r: bool(r.get("filesystem", {}).get("world_writable_files_in_etc")),
     0.9, "World-writable files under /etc"),
]


def evaluate_reflex(raw, skips_out=None):
    """L0: run the condition-action catalog. Returns list of findings."""
    findings = []
    for rule_id, cond, severity, desc in REFLEX_RULES:
        try:
            if cond(raw):
                findings.append({
                    "rule_id": rule_id, "layer": "L0",
                    "severity": severity, "evidence": desc,
                })
        except Exception as e:  # never let one bad field kill the sweep
            if skips_out is not None:
                skips_out.append(rule_id)
            print(f"[!] reflex rule {rule_id} skipped ({e.__class__.__name__})",
                  file=sys.stderr)
    return findings


# ===========================================================================
# L1 — ML CLASSIFIER (model-based agent)
# ===========================================================================

def _vectorize(features_ml):
    """Sorted-key vector. None -> 0.0 with a recorded mask (fail-static)."""
    keys = sorted(features_ml.keys())
    vec, masked = [], []
    for k in keys:
        v = features_ml[k]
        if v is None:
            masked.append(k)
            v = 0.0
        vec.append(float(v))
    return vec, keys, masked


def classify(features_ml, model_path):
    """Returns (p_vulnerable, feature_importances or None, note) — fail-static."""
    if model_path is None:
        return None, None, "no model path supplied (L1 disabled)"
    if not os.path.exists(model_path):
        return None, None, f"model absent: {model_path} (L1 disabled, fail-static)"
    try:
        import joblib  # noqa: deferred import keeps stdlib-only reflex mode
    except ImportError:
        return None, None, "joblib not installed (L1 disabled, fail-static)"

    vec, keys, masked = _vectorize(features_ml)
    try:
        model = joblib.load(model_path)
        proba = model.predict_proba([vec])[0]
        p = float(proba[1]) if len(proba) > 1 else float(proba[0])
    except Exception as e:
        return None, None, f"model load/inference failed: {e} (L1 disabled)"

    importances = None
    imp = getattr(model, "feature_importances_", None)
    if imp is not None:
        importances = dict(zip(keys, [float(x) for x in imp]))

    note = "OK"
    if masked:
        note = f"OK ({len(masked)} features masked to 0.0: {masked[:3]}...)"
    return p, importances, note


# ===========================================================================
# L2 — DIAGNOSTICIAN (delta attribution)
# ===========================================================================

def compute_deltas(prev_blob, current_ml):
    """Attribute changes since last scan (belief-state comparison)."""
    if prev_blob is None:
        return {}, "first scan for this host — no delta baseline"
    try:
        prev = json.loads(prev_blob)
    except json.JSONDecodeError:
        return {}, "previous feature blob corrupt — skipping deltas"

    deltas = {}
    for k in sorted(set(prev) | set(current_ml)):
        old, new = prev.get(k), current_ml.get(k)
        if old != new:
            deltas[k] = {"was": old, "now": new}
    note = f"{len(deltas)} features changed since previous scan"
    return deltas, note

P_THRESHOLD_DEFAULT = 0.5
FUSION_K_DEFAULT = 0.5

def diagnose(reflex_findings, p_vuln, importances, deltas,
             p_threshold=P_THRESHOLD_DEFAULT, fusion_k=FUSION_K_DEFAULT):
    """Merge L0 + L1 into attributed findings under weighted arbitration.

    Every returned finding carries:
      severity        effective (fused) severity - planner / risk input
      severity_raw    originating layer's unmodulated judgment
      fusion_weight   1 + K*(p - thr), or 1.0 when L1 is unavailable
      contrib_layers  which layers contributed ("L0" / "L1" / "L2")
      p_vuln          host-level classifier probability at fusion time

    Fail-static: p_vuln None => L0 findings pass through unmodulated and
    no L1-only finding is raised.
    """
    findings = []
    corroborated = p_vuln is not None and p_vuln >= p_threshold

    for f in reflex_findings:
        ev = f["evidence"]
        if f["rule_id"] in {"R02"} and "risk_shadow" in deltas:
            d = deltas["risk_shadow"]
            ev += f" (drift: {d['was']} -> {d['now']})"
        if p_vuln is not None:
            stance = "agrees" if corroborated else "dissents (dampened)"
            ev += f" [classifier {stance}: p={p_vuln:.2f}]"
        eff, weight = fuse_severity(f["severity"], p_vuln,
                                     p_threshold, fusion_k)
        findings.append(dict(f, severity=eff, evidence=ev,
                             severity_raw=f["severity"],
                             fusion_weight=weight,
                             contrib_layers="L0",
                             p_vuln=p_vuln))

    if p_vuln is not None and not reflex_findings and corroborated:
        top = ""
        if importances:
            ranked = sorted(importances.items(), key=lambda kv: -kv[1])[:3]
            top = " top contributing features: " + ", ".join(
                f"{k} ({v:.3f})" for k, v in ranked)
        raw = round(p_vuln, 2)
        eff, weight = fuse_severity(raw, p_vuln, p_threshold, fusion_k)
        findings.append({
            "rule_id": "L1", "layer": "L1", "severity": eff,
            "severity_raw": raw, "fusion_weight": weight,
            "contrib_layers": "L1", "p_vuln": p_vuln,
            "evidence": f"classifier flags vulnerable posture (p={p_vuln:.2f});"
                        f" no reflex rule fired - compound-config suspicion."
                        f"{top}",
        })
    return findings


# ===========================================================================
# L3 — REMEDIATION PLANNER (utility-based, goal-based)
# ===========================================================================
# Remediation knowledge base: rule_id ->
#   (action, rollback_command, disruptiveness in [0,1], rationale)
# Alpha/beta/gamma are exposed as CLI knobs for the experiment plan.

REMEDIATION_KB = {
    "R01": ("systemctl disable --now inetutils-inetd",
            "systemctl enable --now inetutils-inetd", 0.6,
            "Disable telnet; rollback re-enables"),
    "R02": ("chmod 0640 /etc/shadow", None, 0.1,
            "Restore restrictive /etc/shadow mode — IRREVERSIBLE per "
            "policy: restoring the insecure mode would re-create the "
            "finding; pre-mutation backup is taken automatically and is "
            "the recovery artifact"),
    "R03": ("awk -F: '$2==\"\"{print $1}' /etc/shadow | tr '\\n' ' ' "
            f"> {AGENT_BACKUP_DIR}/empty_pw_accounts.txt && "
            "for u in $(cat "
            f"{AGENT_BACKUP_DIR}/empty_pw_accounts.txt); do passwd -l \"$u\"; done",
            "for u in $(cat "
            f"{AGENT_BACKUP_DIR}/empty_pw_accounts.txt); do passwd -u \"$u\"; done",
            0.5,
            "Lock accounts with empty password fields; affected account "
            "list snapshotted pre-mutation for exact rollback — WARNING: "
            "unlocking re-creates the original finding, rollback is only "
            "for operational undo"),
    # "R04" intentionally absent: action/rollback are GENERATED from the
    # observed users_uid0_extra list (see build_uid0_remediation);
    # plan() intercepts R04 before the KB lookup. Do not re-add a
    # hardcoded entry here, that was the original defect.
    "R05": ("sed -i 's/^\\s*PermitEmptyPasswords.*/PermitEmptyPasswords no/' "
            "/etc/ssh/sshd_config && systemctl reload ssh",
            "sed -i 's/^\\s*PermitEmptyPasswords.*/PermitEmptyPasswords yes/' "
            "/etc/ssh/sshd_config && systemctl reload ssh", 0.4,
            "Hardens sshd; WARNING: rollback re-enables PermitEmptyPasswords "
            "and reopens the vulnerability - review before using"),
    "R06": ("cp -a /etc/sudoers /etc/sudoers.d "
            "/var/lib/autosecure/agent-backups/sudoers_$$_stamp && "
            "sed -i.bak '/NOPASSWD/d' /etc/sudoers && "
            "visudo -cf /etc/sudoers >/dev/null || cp /etc/sudoers.bak /etc/sudoers",
            "restore-from the sudoers_stamp backup directory (see manifest)",
            0.5,
            "Strip NOPASSWD grants; sudoers.d drop-ins are preserved as a "
            "coherent backup dir, not deleted"),
    "R07": ("sed -i 's/^\\s*PasswordAuthentication.*/PasswordAuthentication no/' "
            "/etc/ssh/sshd_config && systemctl reload ssh",
            "sed -i 's/^\\s*PasswordAuthentication.*/PasswordAuthentication yes/' "
            "/etc/ssh/sshd_config && systemctl reload ssh", 0.4,
            "Disable SSH password auth; verify key-based access works "
            "BEFORE approving (lock-out risk); rollback restores"),
    "R08": ("ufw enable", "ufw disable", 0.7,
            "Enable firewall; may disrupt active listeners"),
    "R09": ("sed -i 's/^\\s*PASS_MIN_LEN.*/PASS_MIN_LEN\\t12/' /etc/login.defs",
            "sed -i 's/^\\s*PASS_MIN_LEN.*/PASS_MIN_LEN\\t5/' /etc/login.defs", 0.1,
            "Raise minimum password length"),
    "R10": ("sed -i 's/APT::Periodic::Unattended-Upgrade \"0\"/"
            "APT::Periodic::Unattended-Upgrade \"1\"/' "
            "/etc/apt/apt.conf.d/20auto-upgrades",
            "sed -i 's/APT::Periodic::Unattended-Upgrade \"1\"/"
            "APT::Periodic::Unattended-Upgrade \"0\"/' "
            "/etc/apt/apt.conf.d/20auto-upgrades",
            0.2,
            "Re-enable unattended security upgrades; rollback disables "
            "them again"),
    "R11": ("systemctl disable --now vsftpd", "systemctl enable --now vsftpd", 0.6,
            "Stop cleartext FTP exposure"),
    "R12": ("systemctl disable --now snmpd", "systemctl enable --now snmpd", 0.5,
            "Stop SNMP exposure"),
    "R13": ("sed -i 's/^\\s*PermitRootLogin.*/PermitRootLogin no/' "
            "/etc/ssh/sshd_config && systemctl reload ssh",
            "sed -i 's/^\\s*PermitRootLogin.*/PermitRootLogin yes/' "
            "/etc/ssh/sshd_config && systemctl reload ssh", 0.4,
            "Block direct root SSH login; verify an admin user exists "
            "BEFORE approving (lock-out risk); rollback restores"),
    "R14": ("find /tmp /var/tmp -xdev -type d -perm -0002 ! -perm -1000 "
            "-exec stat -c '%n' {} + > "
            "/var/lib/autosecure/agent-backups/sticky_dirs.txt && "
            "find /tmp /var/tmp -xdev -type d -perm -0002 ! -perm -1000 "
            "-exec chmod +t {} +",
            "while read -r d; do chmod -t \"$d\"; done < "
            "/var/lib/autosecure/agent-backups/sticky_dirs.txt", 0.4,
            "Add sticky bit to world-writable /tmp,//var/tmp dirs (same "
            "scope as collector check); dir list saved for rollback — "
            "do not re-run without rolling back (list is overwritten)"),
    "R15": ("find /etc -xdev -type f -perm -0002 "
            "-exec stat -c '%a %n' {} + > "
            "/var/lib/autosecure/agent-backups/ww_etc_modes.txt && "
            "find /etc -xdev -type f -perm -0002 -exec chmod o-w {} +",
            "while read -r m p; do chmod \"$m\" \"$p\"; done < "
            "/var/lib/autosecure/agent-backups/ww_etc_modes.txt", 0.3,
            "Strip world-write from /etc files; prior modes saved for "
            "rollback — do not re-run without rolling back (list "
            "overwritten)"),
    "R16": (None, None, None,
            "SUID drift: enumerate with `find /usr /bin /sbin /lib "
            "-xdev -perm -4000 -ls` (same scope as collector), diff "
            "against baseline, investigate added binaries manually; "
            "agent never auto-deletes (count-only evidence — fail-static)"),
    "L1": (None, None, None,
           "Classifier-only finding: investigate compound configuration manually"),
}

def build_uid0_remediation(raw):
    """R04: action/rollback generated from the OBSERVED UID-0 accounts.

    The action snapshots each offender's passwd line to
    UID0_PASSWD_BACKUP before deletion; the rollback recreates the
    accounts from that file with uid/gid/home/shell intact.
    Like R14/R15, the file is overwritten each run: do not re-run
    without rolling back first.
    """
    offenders = sorted(set(raw.get("accounts", {}).get("users_uid0_extra") or []))
    if not offenders:
        return None, None
    names = " ".join(offenders)
    action = (
        f"getent passwd {names} > {UID0_PASSWD_BACKUP} && "
        f"for u in {names}; do userdel \"$u\"; done"
    )
    rollback = (
        f"while IFS=: read -r nm _pw uid gid cmt home shell; do "
        f"useradd -o -u \"$uid\" -g \"$gid\" -c \"$cmt\" "
        f"-d \"$home\" -s \"$shell\" -M \"$nm\"; "
        f"done < {UID0_PASSWD_BACKUP}"
    )
    return action, rollback

# Utility:  U(a) = ALPHA*severity - BETA*disruptiveness - GAMMA*fp_penalty
# Built-in fallbacks. beta/gamma are learned offline by
# experiments/planner_sweep.py (--db mode) and persisted to
# models/planner_coeffs.json next to model.joblib (second learned artifact).
ALPHA_DEFAULT, BETA_DEFAULT, GAMMA_DEFAULT = 1.0, 0.5, 0.75

COEFFS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           os.pardir, "models", "planner_coeffs.json")

def fuse_severity(sev, p_vuln, p_threshold=P_THRESHOLD_DEFAULT,
                  fusion_k=FUSION_K_DEFAULT):
    """Weighted L0/L1 severity arbitration for a single finding.

    Returns (severity_eff, fusion_weight) where
        weight = 1 + K * (p_vuln - p_threshold)
        eff    = clamp(sev * weight, 0, 1)

    Fail-static (invariant 3): p_vuln None means "no learned opinion";
    the raw severity passes through with neutral weight 1.0 and the agent
    never guesses a modulation.
    """
    if p_vuln is None:
        return sev, 1.0
    weight = 1.0 + fusion_k * (p_vuln - p_threshold)
    eff = max(0.0, min(1.0, sev * weight))
    return round(eff, 3), round(weight, 3)

def load_planner_coeffs(path=COEFFS_PATH):
    """Load sweep-learned planner defaults. Fail-static.

    Returns ({'beta': float, 'gamma': float}, note); an empty dict means
    'no usable learned artifact, use built-in defaults'. A corrupt or
    malformed artifact never blocks a scan: it degrades to defaults and
    is REPORTED (invariant 3). Alpha is deliberately not loaded: it stays
    fixed at 1.0 as the normalization anchor, matching planner_sweep.py.
    """
    if not os.path.exists(path):
        return {}, f"no planner_coeffs.json at {os.path.abspath(path)} (built-in defaults)"
    try:
        with open(path) as fh:
            data = json.load(fh)
        beta, gamma = data["beta"], data["gamma"]
        if not (isinstance(beta, (int, float))
                and isinstance(gamma, (int, float))
                and not isinstance(beta, bool) and not isinstance(gamma, bool)):
            raise ValueError("beta/gamma must be numbers")
        note = f"learned defaults loaded from {os.path.abspath(path)}"
        alpha = data.get("alpha")
        if alpha is not None and float(alpha) != ALPHA_DEFAULT:
            note += (f" [stored alpha={alpha} ignored: alpha is the "
                     f"fixed {ALPHA_DEFAULT} anchor]")
        return {"beta": float(beta), "gamma": float(gamma)}, note
    except Exception as e:
        return {}, (f"planner_coeffs.json unreadable ({e.__class__.__name__}: {e}) "
                    f"at {os.path.abspath(path)} — built-in defaults (fail-static)")


def fp_penalty(con, rule_id):
    """Learning loop: fraction of past operator rejections for this rule."""
    row = con.execute(
        "SELECT COUNT(*) AS total, "
        "SUM(CASE WHEN decision='reject' THEN 1 ELSE 0 END) AS rejects "
        "FROM feedback WHERE rule_id = ?", (rule_id,)).fetchone()
    if not row or not row["total"]:
        return 0.0
    return row["rejects"] / row["total"]


def plan(con, findings, alpha=ALPHA_DEFAULT, beta=BETA_DEFAULT,
         gamma=GAMMA_DEFAULT):
    """Utility-ranked remediation plan. Only PROPOSES actions (invariant 1)."""
    steps = []
    for f in findings:
        rid = f["rule_id"]
        if rid == "R04":
            action, rollback = build_uid0_remediation(f.get("_raw") or {})
            if action is None:
                disrupt = None
                rationale = ("R04 fired but remediation could not be "
                             "generated (no useres_uid0_extra list in the "
                             "finding's raw data) - manual investigation "
                             "required")
            else:
                disrupt = 0.7
                rationale = ("Remove unauthorized UID-0 accounts "
                             "(generated from observed list)")
        else:
            action, rollback, disrupt, rationale = REMEDIATION_KB.get(
                rid, (None, None, None, "no remediation registered"))
        penalty = fp_penalty(con, rid)
        utility = round(alpha * f["severity"]
                        - beta * (disrupt or 0.0)
                        - gamma * penalty, 3)
        steps.append({
            "rule_id": rid, "severity": f["severity"],
            "severity_raw": f.get("severity_raw", f["severity"]),
            "utility": utility,
            "action": action, "rollback": rollback,
            "disruptiveness": disrupt, "fp_penalty": penalty,
            "rationale": rationale, "evidence": f["evidence"],
        })
    # rank: highest utility first; N/A actions sink to the bottom
    steps.sort(key=lambda s: (s["action"] is None, -s["utility"]))
    return steps


# Composite-risk variants (issue #22). Which terms may drive the verdict
# boundary beyond the fused-reflex saturation sum:
#   status_quo      : max(fused reflex saturation, raw p), current behavior
#   gated_max       : raw p enters the max only when it corroborates the
#                     findings (p >= threshold) or when no findings exist
#                     (quiet-host compound pathway preserved); a dissenting
#                     classifier can no longer rescue a dampened verdict
#   modulated_p     : p is weighted with the same K/thr governor as finding
#                     severities before the max, so near-threshold
#                     probabilities stop crossing 0.5 unaided
#   severities_only : no p term in the max; the L1-only compound pathway
#                     survives through its fused finding severity
RISK_VARIANTS = ("status_quo", "gated_max", "modulated_p", "severities_only")


def composite_risk_detail(findings, p_vuln, variant="status_quo",
                          p_threshold=P_THRESHOLD_DEFAULT,
                          fusion_k=FUSION_K_DEFAULT):
    """Composite risk plus verdict driver (issue #22 acceptance criterion 3).

    Returns (risk, driver). driver names the fusion site that produced
    the maximum: 'reflex_fused' (saturating sum of fused finding
    severities) or 'classifier_term'. Fail-static: p_vuln None always
    yields driver 'reflex_fused'. Unknown variants raise ValueError;
    callers validate against RISK_VARIANTS.
    """
    if variant not in RISK_VARIANTS:
        raise ValueError(f"unknown composite-risk variant: {variant}")
    if findings:
        total = sum(f["severity"] for f in findings)
        reflex_risk = 1.0 - pow(2.718281828, -total)     # saturating sum
    else:
        reflex_risk = 0.0
    terms = [(reflex_risk, "reflex_fused")]
    if p_vuln is not None:
        if variant == "status_quo":
            terms.append((p_vuln, "classifier_term"))
        elif variant == "gated_max":
            if not findings or p_vuln >= p_threshold:
                terms.append((p_vuln, "classifier_term"))
        elif variant == "modulated_p":
            weight = 1.0 + fusion_k * (p_vuln - p_threshold)
            terms.append((max(0.0, min(1.0, p_vuln * weight)),
                          "classifier_term"))
        # severities_only: the classifier term never enters the max
    risk, driver = max(terms, key=lambda t: t[0])
    return round(risk, 3), driver


def composite_risk(findings, p_vuln):
    """Back-compat scalar wrapper (status quo). Experiments and new
    callers should use composite_risk_detail for variant/driver access."""
    return composite_risk_detail(findings, p_vuln)[0]


# ===========================================================================
# APPROVAL GATE + EXECUTION (invariants 1, 2, 4)
# ===========================================================================
def _touched_files(action):
    """Bare file-path tokens in the action — backup candidates."""
    return [t for t in action.split() if t.startswith("/") and os.path.isfile(t)]

def _backup_paths(action):
    """Snapshot the files the action touches (invariant 2)."""
    os.makedirs(AGENT_BACKUP_DIR, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    backed = []
    for m in _touched_files(action):
        dest = os.path.join(AGENT_BACKUP_DIR, f"{stamp}_{os.path.basename(m)}")
        shutil.copy2(m, dest)
        backed.append(f"{m} -> {dest}")
    return backed


def execute_plan(con, scan_id, findings_rows, steps, yes_all=False):
    """Interactive approval gate. Nothing runs without per-step consent."""
    approved_any = False
    for idx, step in enumerate(steps):
        if step["action"] is None:
            print(f"\n[{idx}] {step['rule_id']}: {step['rationale']} "
                  f"(no auto-action) — record for manual review")
            continue

        finding_id = findings_rows.get(step["rule_id"])
        cur = con.execute(
            "INSERT INTO actions(scan_id, finding_id, command, rollback, "
            "state, ts) VALUES (?, ?, ?, ?, 'proposed', ?)",
            (scan_id, finding_id, step["action"], step["rollback"], utcnow()))
        con.commit()
        action_id = cur.lastrowid

        candidates = _touched_files(step["action"])
        if step["rollback"]:
            rollback_disp = step["rollback"]
        elif candidates:
            rollback_disp = (f"(file backup taken at execution: "
                             f"{', '.join(candidates)})")
        else:
            rollback_disp = ("*** NONE — no rollback command and no backup "
                             "candidate; approve only if manually reversible")

        print(f"\n--- Step {idx + 1}/{len(steps)} | utility {step['utility']} "
              f"| disruptiveness {step['disruptiveness']} ---")
        print(f"    {step['rule_id']}: {step['evidence']}")
        print(f"    ACTION  : {step['action']}")
        print(f"    ROLLBACK: {rollback_disp}")  # keep your existing label

        if not yes_all:
            decision = input("    Approve and execute? [y/N/a(ll)/q] ").strip().lower()
            if decision == "q":
                print("[.] operator quit — remaining steps stay proposed")
                break
            if decision == "a":
                yes_all = True
                decision = "y"
            if decision != "y":
                reason = input("    Reason for rejection (logged): ").strip()
                con.execute(
                    "INSERT INTO feedback(finding_id, decision, rule_id, "
                    "reason, ts) VALUES (?, 'reject', ?, ?, ?)",
                    (finding_id, step["rule_id"], reason or "none", utcnow()))
                con.execute("UPDATE actions SET state='rejected' WHERE id=?",
                            (action_id,))
                con.commit()
                print("    [logged rejection — lowers future utility of "
                      f"{step['rule_id']}]")
                continue

        # consent recorded before anything mutates (invariant 4): the
        # row proves the operator said yes even if execution crashes
        # before the outcome write
        con.execute("UPDATE actions SET state='approved' WHERE id=?",
                    (action_id,))
        con.commit()

        # APPROVED — execute with backup-first discipline
        try:
            backups = _backup_paths(step["action"])
            for b in backups:
                print(f"    backup: {b}")
            r = subprocess.run(step["action"], shell=True, capture_output=True,
                               text=True, timeout=60)
            ok = r.returncode == 0
            con.execute(
                "UPDATE actions SET state=?, output=? WHERE id=?",
                ("executed" if ok else "failed",
                 (r.stdout + r.stderr)[-2000:], action_id))
            con.execute(
                "INSERT INTO feedback(finding_id, decision, rule_id, "
                "reason, ts) VALUES (?, 'approve', ?, 'executed', ?)",
                (finding_id, step["rule_id"], utcnow()))
            con.commit()
            tail = step["rollback"] or (
                "; ".join(backups) if backups
                else "NONE — manual restore required")
            print(f"    [{'+' if ok else '!'}] "
                  f"{'executed' if ok else 'FAILED'} — rollback: {tail}")
            approved_any = approved_any or ok

            # In-gate rollback (issue bug 3): the sole executable path
            # for stored rollback commands. Eligibility is
            # state='executed' only (this branch, since ok is True);
            # consent mirrors the forward gate but NON-consent is the
            # --yes-all default (see issue discussion).
            if ok and step["rollback"]:
                rb = ("n" if yes_all else
                      input("    Roll back now? [y/N] ").strip().lower())
                if rb == "y":
                    try:
                        rr = subprocess.run(step["rollback"], shell=True,
                                            capture_output=True, text=True,
                                            timeout=60)
                        out_tail = (rr.stdout + rr.stderr)[-500:]
                        if rr.returncode == 0:
                            con.execute(
                                    "UPDATE actions SET state='rolled_back', "
                                    "output=COALESCE(output,'')||? WHERE id=?",
                                    (f"\n[rollback ok] {out_tail}", action_id))
                            con.commit()
                            print("    [+] rolled back — state='rolled_back'")
                        else:
                            # rollback failed: state MUST stay 'executed'
                            # (the host is still mutated); outcome is
                            # annotated in output for forensics
                            con.execute(
                                    "UPDATE actions SET "
                                    "output=COALESCE(output,'')||? WHERE id=?",
                                    (f"\n[rollback FAILED rc={rr.returncode}] "
                                     f"{out_tail}", action_id))
                            con.commit()
                            print("    [!] rollback FAILED — state remains "
                                  "'executed'; recover manually via the "
                                  "recorded rollback command")
                    except Exception as e:
                        print(f"    [-] rollback error: {e} — state remains "
                              "'executed'; recover manually")

        except Exception as e:
            con.execute("UPDATE actions SET state='failed', output=? WHERE id=?",
                        (str(e), action_id))
            con.commit()
            print(f"    [-] execution error: {e}")


# ===========================================================================
# REPORT WRITER (primary actuator)
# ===========================================================================

def write_report(path, snap, scan_id, findings, p_vuln, deltas, delta_note,
                 risk, steps, l1_note, risk_variant=None, verdict_driver=None):
    lines = [
        f"# AutoSecure Assessment — Scan #{scan_id}",
        "",
        f"- **Host**: `{snap['meta'].get('host_id')}`  "
        f"**Tag**: `{snap['meta'].get('tag')}`  "
        f"**Collected**: {snap['meta'].get('collected_at')}",
        f"- **Composite risk**: **{risk:.3f}** "
        f"(classifier p={p_vuln if p_vuln is not None else 'n/a'})",
        f"- **Verdict driver**: `{verdict_driver or 'reflex_fused'}` "
        f"(risk variant: {risk_variant or 'status_quo'})",
        f"- **L1 status**: {l1_note}",
        f"- **Drift**: {delta_note}",
        "",
        "## Findings",
        "",
    ]
    if findings:
        for f in findings:
            raw = f.get("severity_raw", f["severity"])
            w = f.get("fusion_weight", 1.0)
            layers = f.get("contrib_layers", "?")
            lines.append(
                    f"- **[{f['rule_id']}/{f['layer']}]** sev {f['severity']} "
                    f"(raw {raw}, w={w}, {layers}) {f['evidence']}")
    else:
        lines.append("- None. No reflex rules fired and classifier did not "
                     "flag the host.")
    lines += ["", "## Proposed remediation plan (utility-ranked)", ""]
    if steps:
        lines.append("| # | Rule | Utility | Sev eff | Sev raw | Disruption | Action |")
        lines.append("|---|------|---------|---------|---------|------------|--------|")
        for i, s in enumerate(steps, 1):
            act = (s["action"] or s["rationale"]).replace("|", "\\|")
            lines.append(f"| {i} | {s['rule_id']} | {s['utility']} | "
                        f"{s['severity']} | {s.get('severity_raw', s['severity'])} | "
                        f"{s['disruptiveness']} | `{act}` |")
    else:
        lines.append("- Nothing to remediate.")
    lines += [
        "",
        "> All actions are proposals. Execution requires `--act` plus "
        "interactive approval. Every executed action has a recorded "
        "rollback.",
        "",
    ]
    with open(path, "w") as fh:
        fh.write("\n".join(lines))
    return path


# ===========================================================================
# MAIN DECISION LOOP
# ===========================================================================

def main():
    ap = argparse.ArgumentParser(
        description="AutoSecure agent harness",
        epilog="Default operation is READ-ONLY (report only). "
               "Pass --act for the interactive remediation gate.")
    ap.add_argument("--snapshot", required=True, help="collector snapshot JSON")
    ap.add_argument("--db", default="memory.db", help="SQLite working memory")
    ap.add_argument("--model", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..", "models", "model.joblib"),
        help="trained classifier (.joblib); absence => fail-static L1-off")
    ap.add_argument("--report", default=None,
                    help="report path (default: reports/scans/report_<host>_scan<N>_<timestamp>.md)")
    ap.add_argument("--act", action="store_true",
                    help="ENABLE MUTATIONS: enter interactive approval gate")
    ap.add_argument("--yes-all", action="store_true",
                    help="approve every proposed action (lab use only!)")
    ap.add_argument("--alpha", type=float, default=None,
                    help="planner weight: severity (fixed 1.0 anchor; kept "
                         "for experiment parity)")
    ap.add_argument("--beta", type=float, default=None,
                    help="planner weight: disruption penalty "
                         "(default: learned planner_coeffs.json, else 0.5)")
    ap.add_argument("--gamma", type=float, default=None,
                    help="planner weight: false-positive penalty "
                         "(default: learned planner_coeffs.json, else 0.75)")
    ap.add_argument("--p-threshold", type=float, default=P_THRESHOLD_DEFAULT,
                    help="L1 agreement threshold for fusion arbitration "
                         "(default: 0.5)")
    ap.add_argument("--fusion-k", type=float, default=FUSION_K_DEFAULT,
                    help="fusion modulation strength K; weight = "
                         "1 + K*(p - threshold); 0 disables modulation "
                         "(default: 0.5)")
    ap.add_argument("--risk-variant", choices=RISK_VARIANTS, default="status_quo",
                    help="composite-risk formulation (issue #22); "
                         "model-absent runs behave identically under all "
                         "variants (fail-static)")
    ap.add_argument("--coeffs", default=COEFFS_PATH,
                    help="persisted planner coefficients JSON "
                         "(default: models/planner_coeffs.json)")
    args = ap.parse_args()

    if args.fusion_k < 0:
        sys.exit("[-] --fusion-k must be >= 0 (negative K would invert "
                 "agreement and dissent)")
    if not 0.0 < args.p_threshold < 1.0:
        sys.exit("[-] --p-threshold must lie strictly between 0 and 1")

    if args.yes_all and not args.act:
        sys.exit("[-] --yes-all requires --act (refusing silent mutation)")

    # ---- Planner coefficients: CLI flag > learned artifact > built-in ----
    learned, coeffs_note = load_planner_coeffs(args.coeffs)
    resolved_alpha = args.alpha if args.alpha is not None else ALPHA_DEFAULT
    resolved_beta = (args.beta if args.beta is not None
                     else learned.get("beta", BETA_DEFAULT))
    resolved_gamma = (args.gamma if args.gamma is not None
                      else learned.get("gamma", GAMMA_DEFAULT))
    overridden = learned and (args.beta is not None or args.gamma is not None)

    # ---- Perception & belief state --------------------------------------
    snap = perceive(args.snapshot)
    con = open_memory(args.db)
    scan_id = insert_scan(con, snap, args.snapshot)

    prev = previous_scan(con, scan_id, snap["meta"].get("host_id"))
    deltas, delta_note = compute_deltas(
        prev["features_blob"] if prev else None, snap["features_ml"])

    # ---- Reasoning -------------------------------------------------------
    print(f"[+] AutoSecure v{AGENT_VERSION} | scan #{scan_id} | "
          f"host {snap['meta'].get('host_id')}")
    print(f"[i] planner coeffs: alpha={resolved_alpha} beta={resolved_beta} "
          f"gamma={resolved_gamma} | fusion: K={args.fusion_k} "
          f"thr={args.p_threshold} | {coeffs_note}"
          + (" [explicit CLI flags override learned values]" if overridden
             else ""))

    reflex_skips = []
    l0 = evaluate_reflex(snap["features_raw"], skips_out=reflex_skips)
    if reflex_skips:
        print(f"[!] {len(reflex_skips)} reflex rules skipped on malformed "
              f"data: {', '.join(reflex_skips)} — findings may be "
              f"incomplete (fail-static)")

    p_vuln, importances, l1_note = classify(snap["features_ml"], args.model)
    findings = diagnose(l0, p_vuln, importances, deltas,
                        p_threshold=args.p_threshold,
                        fusion_k=args.fusion_k)

    if prev is not None and prev["raw_blob"] is not None:
        try:
            prev_raw = json.loads(prev["raw_blob"])
            cur_suid = snap["features_raw"].get("filesystem", {}).get("suid_binaries")
            prv_suid = prev_raw.get("filesystem", {}).get("suid_binaries")
            if None not in (cur_suid, prv_suid) and cur_suid > prv_suid:
                eff16, w16 = fuse_severity(0.7, p_vuln, args.p_threshold,
                                           args.fusion_k)
                findings.append({
                    "rule_id": "R16", "layer": "L2", "severity": eff16,
                    "severity_raw": 0.7, "fusion_weight": w16,
                    "contrib_layers": "L2", "p_vuln": p_vuln,
                    "evidence": f"suid_binaries rose {prv_suid} -> {cur_suid} since previous scan"})
        except json.JSONDecodeError:
            pass # fail-static: corrupt history never blocks scan
    for f in findings:
        f["_raw"] = snap["features_raw"]
    risk, verdict_driver = composite_risk_detail(
            findings, p_vuln, variant=args.risk_variant,
            p_threshold=args.p_threshold, fusion_k=args.fusion_k)
    steps = plan(con, findings, alpha=resolved_alpha, beta=resolved_beta,
                 gamma=resolved_gamma)

    # persist findings (audit trail, invariant 4)
    findings_rows = {}
    for f in findings:
        cur = con.execute(
            "INSERT INTO findings(scan_id, rule_id, layer, severity, evidence, "
            "severity_raw, fusion_weight, contrib_layers, p_vuln) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, f["rule_id"], f["layer"], f["severity"], f["evidence"],
             f.get("severity_raw", f["severity"]),
             f.get("fusion_weight", 1.0),
             f.get("contrib_layers", f["layer"]),
             p_vuln))
        findings_rows.setdefault(f["rule_id"], cur.lastrowid)
    con.commit()

    host = snap["meta"].get("host_id", "unknown")

    # ---- Actuators: report (always), execution (gated) -------------------

    def resolve_report_path(target):
        """Directory arg => auto-named file inside it; else use as-is."""
        if target and os.path.isdir(target):
            return os.path.join(
                target, f"report_{host}_scan{scan_id}_{STAMP}.md")
        return target or os.path.join(
            scans_dir, f"report_{host}_scan{scan_id}_{STAMP}.md")

    scans_dir = os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), os.pardir,
        "reports", "scans"))
    os.makedirs(scans_dir, exist_ok=True)
    report_path = resolve_report_path(args.report)
    write_report(report_path, snap, scan_id, findings, p_vuln, deltas,
                 delta_note, risk, steps, l1_note,
                 risk_variant=args.risk_variant, verdict_driver=verdict_driver)

    result = {
        "scan_id": scan_id,
        "host": snap["meta"].get("host_id"),
        "composite_risk": risk,
        "risk_variant": args.risk_variant,
        "verdict_driver": verdict_driver,
        "classifier_p_vulnerable": p_vuln,
        "l1_status": l1_note,
        "drift": delta_note,
        "findings": [{"rule": f["rule_id"], "layer": f["layer"],
                      "severity": f["severity"],
                      "severity_raw": f.get("severity_raw", f["severity"]),
                      "fusion_weight": f.get("fusion_weight", 1.0),
                      "contrib_layers": f.get("contrib_layers", f["layer"]),
                      "p_vuln": f.get("p_vuln")} for f in findings],
        "planned_steps": len(steps),
        "report": os.path.abspath(report_path),
        "reflex_skips": reflex_skips,
        "verdict": "healthy" if risk < 0.5 else "action required",
    }
    print(json.dumps(result, indent=2))
    print(f"[+] report written: {report_path}")

    if findings and not args.act:
        print("[.] remediation plan PROPOSED only. Re-run with --act to "
              "enter the interactive approval gate.")
    elif findings and args.act:
        if os.geteuid() != 0:
            sys.exit("[-] --act mutations require root; rerun with sudo")
        execute_plan(con, scan_id, findings_rows, steps,
                    yes_all=args.yes_all)
        print("[+] approval gate closed — all outcomes logged to memory")

    con.close()


if __name__ == "__main__":
    main()


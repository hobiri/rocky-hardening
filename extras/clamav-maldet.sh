#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -f "${SCRIPT_DIR}/config.sh" ]] || [[ ! -f "${SCRIPT_DIR}/helpers.sh" ]]; then
    echo "Error: Required files not found. Run from the repository directory."
    exit 1
fi

# Load config and helpers once
source "${SCRIPT_DIR}/config.sh"
source "${SCRIPT_DIR}/helpers.sh"

# Extra: ClamAV antivirus + Linux Malware Detect (maldet)
# Not hardening in the strict sense: it adds malware detection for the files
# users upload (e.g. SFTP). Works on Rocky Linux 9 and 10.
log_info "Extra: Installing ClamAV and Linux Malware Detect (maldet)"

check_root

# ---------------------------------------------------------------------------
# Settings (override any of them in config.sh)
# ---------------------------------------------------------------------------
# maldet is downloaded from the GitHub release and verified against a pinned
# SHA-256. The "maldetect-current" tarball on rfxn.com is NOT used: its
# published checksum did not match the file when this script was written.
# To upgrade: set both values from https://github.com/rfxn/linux-malware-detect/releases
MALDET_VERSION="${MALDET_VERSION:-2.0.1}"
MALDET_SHA256="${MALDET_SHA256:-26674c72208a4c32ae4ed8770a2b5c036b35c0894a4812450df11c5a53d7d8e5}"
MALDET_URL="https://github.com/rfxn/linux-malware-detect/releases/download/v${MALDET_VERSION}/maldet-${MALDET_VERSION}.tar.gz"

MALDET_EMAIL="${MALDET_EMAIL:-}"                          # alert address (needs a working MTA); empty = no email
MALDET_QUARANTINE="${MALDET_QUARANTINE:-0}"               # 1 = move detected files to quarantine (default: alert only)
MALDET_MONITOR_PATHS="${MALDET_MONITOR_PATHS:-/var/sftp /var/www}"  # real-time (inotify) paths, existing ones only
CLAMAV_DAEMON="${CLAMAV_DAEMON:-auto}"                    # auto = clamd only with >= 2 GB RAM, 1 = always, 0 = never

if [[ -n "$MALDET_EMAIL" && ! "$MALDET_EMAIL" =~ ^[A-Za-z0-9._%+@,-]+$ ]]; then
    log_error "MALDET_EMAIL contains unexpected characters: $MALDET_EMAIL"
fi
if [[ "$MALDET_QUARANTINE" != "0" && "$MALDET_QUARANTINE" != "1" ]]; then
    log_error "MALDET_QUARANTINE must be 0 or 1"
fi

# ---------------------------------------------------------------------------
# 1. ClamAV
# ---------------------------------------------------------------------------
log_info "Installing EPEL and ClamAV"

dnf install -y epel-release

# Some ClamAV dependencies live in CRB; 'crb' is shipped by epel-release
if command -v crb >/dev/null 2>&1; then
    crb enable || log_warning "Could not enable the CRB repository"
fi

dnf install -y clamav clamd clamav-freshclam

# Packaged configs may ship with an active "Example" line that makes the
# daemons refuse to start
for conf in /etc/freshclam.conf /etc/clamd.d/scan.conf; do
    if [[ -f "$conf" ]]; then
        sed -i -E 's/^Example([[:space:]]|$)/#Example\1/' "$conf"
    fi
done

# Download the signature database once now: clamd does not start without it
log_info "Downloading ClamAV signatures (freshclam)..."
freshclam --quiet || log_warning "Initial freshclam failed: signatures will be fetched by the clamav-freshclam service"

systemctl enable --now clamav-freshclam

# clamd keeps the whole database in memory (~1.2 GB or more)
mem_mb="$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)"
if [[ "$CLAMAV_DAEMON" == "auto" ]]; then
    if (( mem_mb >= 2000 )); then CLAMAV_DAEMON=1; else CLAMAV_DAEMON=0; fi
fi

if [[ "$CLAMAV_DAEMON" == "1" ]]; then
    # Let clamd (clamd_t) read files anywhere, not only its own labeled paths
    if selinuxenabled 2>/dev/null && getsebool antivirus_can_scan_system >/dev/null 2>&1; then
        setsebool -P antivirus_can_scan_system on
    fi
    systemctl enable --now clamd@scan
    log_success "clamd@scan enabled (${mem_mb} MB RAM)"
else
    log_info "clamd not enabled (${mem_mb} MB RAM, CLAMAV_DAEMON=$CLAMAV_DAEMON): clamscan is still used by maldet"
fi

log_success "ClamAV installed"

# ---------------------------------------------------------------------------
# 2. Linux Malware Detect
# ---------------------------------------------------------------------------
log_info "Installing Linux Malware Detect ${MALDET_VERSION}"

# cronie runs the daily scan and signature updates
dnf install -y cronie perl tar logrotate curl
systemctl enable --now crond

# Needed only by the real-time monitor
dnf install -y inotify-tools || log_warning "inotify-tools not available: real-time monitoring will be skipped"

MALDET_BIN="/usr/local/maldetect/maldet"

if [[ -x "$MALDET_BIN" ]] && "$MALDET_BIN" --version 2>/dev/null | grep -qF "$MALDET_VERSION"; then
    log_info "maldet ${MALDET_VERSION} is already installed"
else
    workdir="$(mktemp -d)"
    trap 'rm -rf "$workdir"' EXIT

    curl -fsSL -o "${workdir}/maldet.tar.gz" "$MALDET_URL"

    if ! echo "${MALDET_SHA256}  ${workdir}/maldet.tar.gz" | sha256sum -c - >/dev/null 2>&1; then
        log_error "SHA-256 mismatch for ${MALDET_URL}: refusing to install. If you changed MALDET_VERSION, also set MALDET_SHA256."
    fi

    tar -xzf "${workdir}/maldet.tar.gz" -C "$workdir" --no-same-owner
    src_dir="$(find "$workdir" -mindepth 1 -maxdepth 1 -type d -name 'maldet*' | head -n 1)"
    [[ -n "$src_dir" && -x "${src_dir}/install.sh" ]] || log_error "Unexpected maldet archive layout"

    (cd "$src_dir" && ./install.sh)
    log_success "maldet ${MALDET_VERSION} installed"
fi

MALDET_CNF="/usr/local/maldetect/conf.maldet"
[[ -f "$MALDET_CNF" ]] || log_error "$MALDET_CNF not found after installation"

backup_file "$MALDET_CNF"

# Set key="value" in conf.maldet (replace the line or append it)
set_maldet_opt() {
    local key="$1" val="$2"
    if grep -qE "^${key}=" "$MALDET_CNF"; then
        sed -i -E "s|^${key}=.*|${key}=\"${val}\"|" "$MALDET_CNF"
    else
        echo "${key}=\"${val}\"" >> "$MALDET_CNF"
    fi
}

# Keep the pinned version: the built-in self-update would download code from
# rfxn.com that bypasses the checksum above. Malware signatures keep updating.
set_maldet_opt autoupdate_version 0
set_maldet_opt autoupdate_signatures 1
set_maldet_opt quarantine_hits "$MALDET_QUARANTINE"

if [[ -n "$MALDET_EMAIL" ]]; then
    set_maldet_opt email_alert 1
    set_maldet_opt email_addr "$MALDET_EMAIL"
    log_warning "Email alerts need a working MTA/mail command on this host"
fi

# Real-time monitoring of the configured paths (only those that exist)
MONITOR_FILE="/usr/local/maldetect/monitor_paths"
: > "$MONITOR_FILE"
for path in $MALDET_MONITOR_PATHS; do
    if [[ -d "$path" ]]; then
        echo "$path" >> "$MONITOR_FILE"
    else
        log_info "Monitor path $path does not exist: skipped"
    fi
done

if [[ -s "$MONITOR_FILE" ]] && command -v inotifywait >/dev/null 2>&1; then
    set_maldet_opt default_monitor_mode "$MONITOR_FILE"
    systemctl enable maldet.service
    systemctl restart maldet.service
    log_success "maldet real-time monitor watching: $(paste -sd' ' "$MONITOR_FILE")"
else
    log_warning "Real-time monitor not started (no existing path in MALDET_MONITOR_PATHS, or inotify-tools missing)"
fi

log_success "ClamAV and maldet configured"
log_info "Scan a path:        maldet -a /path/to/scan"
log_info "Events and hits:    tail -f /var/log/maldet/event_log"
log_info "Daily scan and signature updates run from cron (/etc/cron.daily/maldet)"

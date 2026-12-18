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

# Extra: install ClamAV and Linux Malware Detect (maldet). INSTALL ONLY.
# Not hardening in the strict sense. This script installs the software and
# nothing else: no daemon enabled or started, no cron job, no configuration
# change, no scan. Everything is run by hand afterwards. (The only network
# activity besides the package downloads is the one-time signature download that
# maldet's own installer performs.)
# Works on Rocky Linux 9 and 10.
log_info "Extra: Installing ClamAV and Linux Malware Detect (maldet), install only"

check_root

# maldet is downloaded from the GitHub release and verified against a pinned
# SHA-256. The "maldetect-current" tarball on rfxn.com is NOT used: its
# published checksum did not match the file when this script was written.
# To use another release set both values in config.sh
# (https://github.com/rfxn/linux-malware-detect/releases).
MALDET_VERSION="${MALDET_VERSION:-2.0.1}"
MALDET_SHA256="${MALDET_SHA256:-26674c72208a4c32ae4ed8770a2b5c036b35c0894a4812450df11c5a53d7d8e5}"
MALDET_URL="https://github.com/rfxn/linux-malware-detect/releases/download/v${MALDET_VERSION}/maldet-${MALDET_VERSION}.tar.gz"

# ---------------------------------------------------------------------------
# 1. ClamAV (clamscan + freshclam binaries only: no clamd, nothing enabled)
# ---------------------------------------------------------------------------
log_info "Installing EPEL and ClamAV"

dnf install -y epel-release

# Some ClamAV dependencies live in CRB; 'crb' is shipped by epel-release
if command -v crb >/dev/null 2>&1; then
    crb enable || log_warning "Could not enable the CRB repository"
fi

dnf install -y clamav clamav-freshclam

# Make sure the freshclam daemon unit is not left enabled
if systemctl is-enabled --quiet clamav-freshclam 2>/dev/null; then
    systemctl disable --now clamav-freshclam
fi

log_success "ClamAV installed (no service enabled)"

# ---------------------------------------------------------------------------
# 2. Linux Malware Detect
# ---------------------------------------------------------------------------
log_info "Installing Linux Malware Detect ${MALDET_VERSION}"

dnf install -y tar curl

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

    # The maldet installer enables its systemd service and drops cron jobs
    # (daily scan, signature update, watchdog, hosting-panel helper). Undo that:
    # nothing may run until the administrator decides so.
    systemctl disable --now maldet.service >/dev/null 2>&1 || true
    # On an upgrade of a host that was monitoring, the installer restarts the monitor
    "$MALDET_BIN" -k >/dev/null 2>&1 || true
    rm -f /etc/cron.daily/maldet \
          /etc/cron.weekly/maldet-watchdog \
          /etc/cron.d/maldet_pub \
          /etc/cron.d/maldet-sigup

    log_success "maldet ${MALDET_VERSION} installed (service disabled, cron jobs removed)"
fi

log_success "ClamAV and maldet installed. Nothing is running or scheduled."
log_info "Manual use:"
log_info "  freshclam                  update the ClamAV signatures"
log_info "  maldet -u                  update the maldet signatures"
log_info "  maldet -a /path/to/scan    scan a path (add -b to run in background)"
log_info "Hits are written to /var/log/maldet/event_log"

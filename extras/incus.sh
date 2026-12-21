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

# Extra: Incus (system containers and VMs) on a hardened host.
# Not hardening in the strict sense, so it is not part of the main run.
# Works on Rocky Linux 9 and 10. See docs/INCUS.md.
#
# What it does:
#   1. installs Incus (community COPR neelc/incus, deps from EPEL) and, optionally, qemu for VMs
#   2. sets the subuid/subgid ranges root needs for unprivileged containers
#   3. writes the sysctl/limits tuning Incus recommends (separate files, no clash with step 04)
#   4. starts Incus and, unless disabled, runs a minimal "incus admin init"
#   5. records INCUS_BRIDGES in config.sh and re-applies steps 04 and 08, so that the
#      hardening (IP forwarding off, firewall policy drop) lets the bridge work
#
# Options (environment variables; override on the command line):
#   INCUS_VMS=1        also install qemu-kvm and the agent so VMs can run (default: 0)
#   INCUS_INIT=1       initialize Incus when it is not initialized yet (default: 1)
#   INCUS_PRESEED=FILE initialize with "incus admin init --preseed" from this YAML file instead
#                      of --minimal (see extras/incus-preseed.example.yaml)
#   INCUS_ADD_USER=0   add $USER_NAME to incus-admin (default: 0). Members are ROOT-EQUIVALENT.
#   INCUS_BRIDGE_NAME  bridge(s) to open in the firewall, space separated. Default: every
#                      managed bridge found after the initialization, else incusbr0
INCUS_VMS="${INCUS_VMS:-0}"
INCUS_INIT="${INCUS_INIT:-1}"
INCUS_ADD_USER="${INCUS_ADD_USER:-0}"
INCUS_PRESEED="${INCUS_PRESEED:-}"
INCUS_BRIDGE_NAME="${INCUS_BRIDGE_NAME:-}"

log_info "Extra: Installing Incus"

check_root

validate_bridges() {
    local br
    for br in $1; do
        [[ "$br" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || log_error "Invalid bridge name: '$br'"
    done
}
validate_bridges "$INCUS_BRIDGE_NAME"

if [[ -n "$INCUS_PRESEED" ]]; then
    [[ -f "$INCUS_PRESEED" && -r "$INCUS_PRESEED" ]] || log_error "INCUS_PRESEED file not found or not readable: $INCUS_PRESEED"
    # A preseed can hold secrets (trust password, certificates): warn if others can read it
    if [[ -n "$(find "$INCUS_PRESEED" -perm /o+r -print 2>/dev/null)" ]]; then
        log_warning "$INCUS_PRESEED is world-readable: chmod 600 it if it contains secrets"
    fi
fi

# ---------------------------------------------------------------------------
# 1. Repositories and packages
# ---------------------------------------------------------------------------
. /etc/os-release
EL_MAJOR="${VERSION_ID%%.*}"
[[ "$EL_MAJOR" == "9" || "$EL_MAJOR" == "10" ]] || log_error "Unsupported release ${VERSION_ID}: Rocky Linux 9 or 10 required"

dnf install -y epel-release dnf-plugins-core

# The Incus RPMs are not in EPEL: they come from a community COPR (not an official
# Incus or Rocky repository). EPEL provides the dependencies.
COPR_REPO="/etc/yum.repos.d/neelc-incus.repo"
if [[ "$EL_MAJOR" == "10" ]]; then
    # 'dnf copr enable' does not work on EL10: fetch the repo file directly
    if [[ ! -f "$COPR_REPO" ]]; then
        curl -fsSL -o "$COPR_REPO" \
            "https://copr.fedorainfracloud.org/coprs/neelc/incus/repo/rhel+epel-10/neelc-incus-rhel+epel-10.repo"
        chmod 644 "$COPR_REPO"
    fi
else
    command -v crb >/dev/null 2>&1 && { crb enable || log_warning "Could not enable the CRB repository"; }
    dnf copr enable -y neelc/incus
fi

PACKAGES=(incus incus-tools)
# SELinux policy module, when the COPR ships it (keeps Incus working in enforcing mode)
if dnf -q list --available incus-selinux >/dev/null 2>&1; then
    PACKAGES+=(incus-selinux)
else
    log_warning "incus-selinux not available in the repository: check 'ausearch -m avc -ts recent' if Incus is denied"
fi
if [[ "$INCUS_VMS" == "1" ]]; then
    PACKAGES+=(qemu-kvm)
    dnf -q list --available incus-agent >/dev/null 2>&1 && PACKAGES+=(incus-agent)
fi

dnf install -y "${PACKAGES[@]}"
log_success "Incus installed"

# ---------------------------------------------------------------------------
# 2. subuid/subgid for root (unprivileged containers)
# ---------------------------------------------------------------------------
for f in /etc/subuid /etc/subgid; do
    touch "$f"
    if ! grep -q '^root:' "$f"; then
        echo "root:1000000:1000000000" >> "$f"
        log_info "Added the root id range to $f"
    fi
done

# ---------------------------------------------------------------------------
# 3. Kernel tuning recommended by Incus
# ---------------------------------------------------------------------------
# Keys here do not overlap with 90-hobiri-security.conf (kernel.dmesg_restrict is
# already set to 1 by step 04).
cat > /etc/sysctl.d/91-hobiri-incus.conf << 'EOF'
# Recommended by the Incus production setup guide
fs.aio-max-nr = 524288
fs.inotify.max_queued_events = 1048576
fs.inotify.max_user_instances = 1048576
fs.inotify.max_user_watches = 1048576
kernel.keys.maxbytes = 2000000
kernel.keys.maxkeys = 2000
net.ipv4.neigh.default.gc_thresh3 = 8192
net.ipv6.neigh.default.gc_thresh3 = 8192
vm.max_map_count = 262144
EOF
chmod 644 /etc/sysctl.d/91-hobiri-incus.conf
# The IPv6 key does not exist when IPv6 is disabled: do not fail on it
sysctl -p /etc/sysctl.d/91-hobiri-incus.conf >/dev/null 2>&1 || log_warning "Some Incus sysctl keys could not be applied now (applied at next boot)"

# ---------------------------------------------------------------------------
# 4. Service, group, initialization
# ---------------------------------------------------------------------------
getent group incus-admin >/dev/null || groupadd -r incus-admin

if [[ "$INCUS_ADD_USER" == "1" ]]; then
    if id "$USER_NAME" >/dev/null 2>&1; then
        usermod -aG incus-admin "$USER_NAME"
        log_warning "$USER_NAME added to incus-admin: members have root-equivalent access to the host"
    else
        log_warning "User $USER_NAME does not exist: not added to incus-admin"
    fi
fi

# Restart (not just start) so a daemon already running picks up the new id ranges
systemctl enable incus.socket incus.service
systemctl restart incus.service

# Wait for the daemon
for _ in $(seq 1 30); do
    incus info >/dev/null 2>&1 && break
    sleep 1
done
incus info >/dev/null 2>&1 || log_error "Incus did not start: see 'journalctl -u incus'"

if [[ "$INCUS_INIT" == "1" ]]; then
    # A preseed (or --minimal) on an initialized server would clash with what exists
    if [[ -n "$(incus storage list --format csv 2>/dev/null)" ]] || incus network show incusbr0 >/dev/null 2>&1; then
        log_info "Incus is already initialized (storage pool or incusbr0 exists): skipping init"
    elif [[ -n "$INCUS_PRESEED" ]]; then
        incus admin init --preseed < "$INCUS_PRESEED"
        log_success "Incus initialized from preseed $INCUS_PRESEED"
    else
        # --minimal: dir storage pool on /var/lib/incus, NAT bridge, local unix socket only
        # (nothing listens on the network).
        incus admin init --minimal
        if [[ "${IPV6:-0}" != "1" ]]; then
            # IPv6 is disabled system-wide by step 04
            incus network set incusbr0 ipv6.address none 2>/dev/null || true
        fi
        log_success "Incus initialized (bridge: incusbr0)"
    fi
fi

# Bridges to open in the firewall: explicit setting, else every managed bridge, else incusbr0
if [[ -z "$INCUS_BRIDGE_NAME" ]]; then
    INCUS_BRIDGE_NAME="$(incus network list --format csv --columns nmt 2>/dev/null \
        | awk -F, '$2=="YES" && $3=="bridge" {printf "%s ", $1}' | sed 's/ $//')"
    # Bridges matching INCUS_ISOLATED_PREFIX (config.sh) are handled by their own rules
    if [[ -n "${INCUS_ISOLATED_PREFIX:-}" ]]; then
        shared=""
        for br in $INCUS_BRIDGE_NAME; do
            [[ "$br" == "$INCUS_ISOLATED_PREFIX"* ]] || shared+="$br "
        done
        INCUS_BRIDGE_NAME="${shared% }"
    fi
    INCUS_BRIDGE_NAME="${INCUS_BRIDGE_NAME:-incusbr0}"
    validate_bridges "$INCUS_BRIDGE_NAME"
fi
log_info "Bridge(s) to open in the firewall: $INCUS_BRIDGE_NAME"

# ---------------------------------------------------------------------------
# 5. Let the hardening know about the bridge, then re-apply the affected steps
# ---------------------------------------------------------------------------
CONFIG="${SCRIPT_DIR}/config.sh"
if grep -qE '^INCUS_BRIDGES=' "$CONFIG"; then
    log_info "INCUS_BRIDGES already set in config.sh: $(grep -E '^INCUS_BRIDGES=' "$CONFIG")"
else
    backup_file "$CONFIG"
    # Insert after the commented example so the setting stays with its documentation
    sed -i "s|^#INCUS_BRIDGES=.*|INCUS_BRIDGES=\"${INCUS_BRIDGE_NAME}\"       # Incus bridge(s), space separated (set by extras/incus.sh)|" "$CONFIG"
    grep -qE '^INCUS_BRIDGES=' "$CONFIG" || printf '\nINCUS_BRIDGES="%s"\n' "$INCUS_BRIDGE_NAME" >> "$CONFIG"
    log_info "INCUS_BRIDGES=\"${INCUS_BRIDGE_NAME}\" written to config.sh"
fi

# Re-source so the steps (separate processes) and this shell see the value
source "$CONFIG"
export INCUS_BRIDGES

log_info "Re-applying step 04 (forwarding) and step 08 (firewall) for the bridge"
"${SCRIPT_DIR}/steps/04-system-limits.sh"
"${SCRIPT_DIR}/steps/08-nft-firewall-configuration.sh"

log_success "Incus ready. Try: incus launch images:rockylinux/10 c1 && incus list"
log_info "Run 'incus' as root or as a member of incus-admin (log out and in after joining the group)."
log_info "Details, VM notes and troubleshooting: docs/INCUS.md"

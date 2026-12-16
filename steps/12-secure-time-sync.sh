#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -f "${SCRIPT_DIR}/config.sh" ]] || [[ ! -f "${SCRIPT_DIR}/helpers.sh" ]]; then
    echo "Error: Required files not found. Run from script directory."
    exit 1
fi

# Load config and helpers once
source "${SCRIPT_DIR}/config.sh"
source "${SCRIPT_DIR}/helpers.sh"

# 12. Configure secure time synchronization
log_info "Step 12: Configuring secure time synchronization"

dnf install -y chrony

backup_file "/etc/chrony.conf"
cat > /etc/chrony.conf << 'EOF'
# Use Rocky Linux NTP servers
server 0.rocky.pool.ntp.org iburst
server 1.rocky.pool.ntp.org iburst
server 2.rocky.pool.ntp.org iburst
server 3.rocky.pool.ntp.org iburst

# Record the rate at which the system clock gains/losses time
driftfile /var/lib/chrony/drift

# Allow the system clock to be stepped in the first three updates
makestep 1.0 3

# Enable kernel synchronization
rtcsync

# Specify directory for log files
logdir /var/log/chrony

# Select which information is logged
log measurements statistics tracking

# Client only. No 'allow' directive on purpose: 'allow 127.0.0.1' turns chronyd
# into an NTP server listening on UDP/123, which is the opposite of hardening.

# Leap seconds and NTS key/cookie storage (present in the stock configuration)
leapsectz right/UTC
ntsdumpdir /var/lib/chrony
EOF

systemctl enable chronyd
# restart: enable --now would leave an already running chronyd on the old configuration
systemctl restart chronyd
log_success "Secure time synchronization configured"
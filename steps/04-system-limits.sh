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

# 4. Configure system security limits
log_info "Step 4: Configuring system security limits"

cat > /etc/security/limits.d/90-hobiri-security.conf << 'EOF'
# Prevent fork bombs
* hard nproc 4096
root hard nproc unlimited

# Limit core dumps
* hard core 0
root hard core 0

# Maximum locked memory (64KB)
* soft memlock 65536
* hard memlock 65536

# Maximum number of open files
* soft nofile 65536
* hard nofile 65536
root soft nofile 65536
root hard nofile 65536
EOF

# Limit SFTP users group to 5 concurrent logins
# echo "# Limit SFTP users group to 5 concurrent logins" > /etc/security/limits.d/90-hobiri-security.conf
# echo "@${SFTP_USERS_GROUP} hard maxlogins 5" >> /etc/security/limits.d/90-hobiri-security.conf
# echo "@${SFTP_USERS_GROUP} soft maxlogins 4" >> /etc/security/limits.d/90-hobiri-security.conf

# Packet forwarding stays off unless an Incus bridge is configured (config.sh:
# INCUS_BRIDGES / INCUS_ISOLATED_PREFIX): containers reach the network through the host, which routes.
if [[ -n "${INCUS_BRIDGES:-}" ]]; then
    FORWARD_IPV4=1
    FORWARD_IPV6=1
    log_info "Incus bridge(s) configured (${INCUS_BRIDGES:-}${INCUS_ISOLATED_PREFIX:+ ${INCUS_ISOLATED_PREFIX}*}): enabling packet forwarding"
else
    FORWARD_IPV4=0
    FORWARD_IPV6=0
fi

cat > /etc/sysctl.d/90-hobiri-security.conf << EOF
# Network Security
net.core.bpf_jit_harden = 2
net.core.somaxconn = 65535
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_max_tw_buckets = 1440000
net.ipv4.ip_forward = ${FORWARD_IPV4}
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.default.log_martians = 1
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.default.accept_source_route = 0
EOF

if [[ -n "${UNPRIVILEGED_PORT_START:-}" ]]; then
    echo "net.ipv4.ip_unprivileged_port_start=${UNPRIVILEGED_PORT_START}" >> /etc/sysctl.d/90-hobiri-security.conf
fi

# Handle IPv6 disabling based on config.sh
if [[ "${IPV6:-0}" == "0" ]]; then
    echo "net.ipv6.conf.all.forwarding = ${FORWARD_IPV6}" >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.all.disable_ipv6 = 1' >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.default.disable_ipv6 = 1' >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.lo.disable_ipv6 = 1' >> /etc/sysctl.d/90-hobiri-security.conf
else
    echo "net.ipv6.conf.all.forwarding = ${FORWARD_IPV6}" >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.all.disable_ipv6 = 0' >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.default.disable_ipv6 = 0' >> /etc/sysctl.d/90-hobiri-security.conf
    echo 'net.ipv6.conf.lo.disable_ipv6 = 0' >> /etc/sysctl.d/90-hobiri-security.conf
fi

# Additional security parameters
cat >> /etc/sysctl.d/90-hobiri-security.conf << 'EOF'
# Kernel Security
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.kexec_load_disabled = 1
kernel.kptr_restrict = 2
kernel.perf_event_paranoid = 3
kernel.unprivileged_bpf_disabled = 1
kernel.sysrq = 0
fs.suid_dumpable = 0
fs.protected_fifos = 2
fs.protected_regular = 2
# System Limits
fs.file-max = 2097152
kernel.pid_max = 4194304
EOF

sysctl -p /etc/sysctl.d/90-hobiri-security.conf

# No core dumps at all (limits.d only covers PAM sessions, not systemd services)
mkdir -p /etc/systemd/coredump.conf.d
cat > /etc/systemd/coredump.conf.d/90-hobiri-security.conf << 'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF

log_success "Configured system security limits"
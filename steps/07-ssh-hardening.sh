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

# 7. SSH Hardening
log_info "Step 7: Hardening SSH configuration"
backup_file "/etc/ssh/sshd_config"

groupadd -g 9999 "$SSH_USERS_GROUP" 2>/dev/null || true
groupadd -g 9998 "$SFTP_USERS_GROUP" 2>/dev/null || true
usermod -aG "$SSH_USERS_GROUP" "$USER_NAME"

# Base directory of the SFTP chroots (ChrootDirectory /var/sftp/%u). sshd
# requires every path component of a chroot to be owned by root and not
# writable by group/others, otherwise the login fails with
# "bad ownership or modes for chroot directory".
install -d -m 755 -o root -g root /var/sftp

# Refuse to continue if the admin user has no usable key: password
# authentication and root login are about to be disabled.
ssh_user_home="$(getent passwd "$USER_NAME" | cut -d: -f6)"
if ! grep -qE '^(ssh-|ecdsa-|sk-)' "${ssh_user_home}/.ssh/authorized_keys" 2>/dev/null; then
    log_error "No valid SSH public key in ${ssh_user_home}/.ssh/authorized_keys. Set USER_PUB_KEY in config.sh, otherwise you would be locked out."
fi

# Create login banner
cat > /etc/issue.net << 'EOF'
===============================================================
This system is for authorized use only.

All access is monitored and logged for security purposes.
Unauthorized access attempts are a violation of company policy
and applicable laws.

By continuing, you agree to comply with all security policies.
===============================================================
EOF
chmod 444 /etc/issue.net

# Generate SSH host keys if they do not exist
[[ -f /etc/ssh/ssh_host_ed25519_key ]] || ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""
[[ -f /etc/ssh/ssh_host_rsa_key ]] || ssh-keygen -t rsa -b 4096 -f /etc/ssh/ssh_host_rsa_key -N ""

# IPv6 support follows config.sh
if [[ "${IPV6:-0}" == "1" ]]; then
    SSH_ADDRESS_FAMILY="any"
else
    SSH_ADDRESS_FAMILY="inet"
fi

# Create SSH configuration in drop-in directory
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/10-hobiri-security.conf << EOF
# Network and Protocol
Port $SSH_PORT
AddressFamily $SSH_ADDRESS_FAMILY

# Host Keys
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key

# Logging
SyslogFacility AUTH
LogLevel INFO

# Authentication
LoginGraceTime 60
PermitRootLogin no
StrictModes yes
MaxAuthTries 3
MaxSessions 10
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
KerberosAuthentication no
GSSAPIAuthentication no
UsePAM yes

# User Access
AllowGroups $SSH_USERS_GROUP $SFTP_USERS_GROUP
DenyUsers root

# Security Features
X11Forwarding no
PrintMotd no
PrintLastLog yes
TCPKeepAlive yes
PermitUserEnvironment no
Compression no
ClientAliveInterval 300
ClientAliveCountMax 2
UseDNS no
MaxStartups 10:30:100
PermitTunnel no

# Crypto Settings: intentionally not overridden here. Ciphers/MACs/KexAlgorithms
# come from the system crypto-policies (includes the post-quantum key exchange
# of OpenSSH 9.9). Tighten with: update-crypto-policies --set DEFAULT:NO-SHA1

# Banner (global: must stay outside the Match block below)
Banner /etc/issue.net

# SFTP Configuration for SFTP-only users
Match Group $SFTP_USERS_GROUP
    ChrootDirectory /var/sftp/%u
    ForceCommand internal-sftp
    AllowTcpForwarding no
    X11Forwarding no
    PasswordAuthentication yes
    MaxSessions 5
    ClientAliveInterval 600
    ClientAliveCountMax 1
EOF
chmod 600 /etc/ssh/sshd_config.d/10-hobiri-security.conf

# Test SSH configuration
if sshd -t; then
    # firewalld is still active until step 8: open the new port in the runtime
    # configuration so the session is not cut off between step 7 and step 8
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
        firewall-cmd --add-port="${SSH_PORT}/tcp" >/dev/null \
            && log_info "Temporarily opened ${SSH_PORT}/tcp in firewalld (runtime only)"
    fi

    systemctl restart sshd
    sleep 1
    log_info "Testing SSH configuration..."
    
    # A real login test is not possible here: root login is disabled, so check the listener
    if ss -tln | grep -qE ":${SSH_PORT}[[:space:]]"; then
        log_success "sshd is listening on port ${SSH_PORT}"
    else
        log_warning "SSH connectivity test failed - manual verification required"
        echo "CRITICAL: Test SSH access before rebooting!"
        echo "Command: ssh -p $SSH_PORT $USER_NAME@\$(hostname -I | awk '{print \$1}')"
    fi
else
    log_error "SSH service restart failed"
    exit 1
fi

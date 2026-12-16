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

# 8. NFT Firewall Configuration
log_info "Step 8: Configuring NFT firewall"

# Disable and stop firewalld
systemctl disable --now firewalld 2>/dev/null || true

# Install and configure nftables
dnf install -y nftables

# IPv6 neighbor discovery is required for IPv6 to work at all
if [[ "${IPV6:-0}" == "1" ]]; then
    NFT_ND_RULE='ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept'
else
    NFT_ND_RULE='# IPv6 disabled: no neighbor discovery rule needed'
fi

# Create nftables configuration
cat > /etc/nftables/hobiri-security.nft << EOF
#!/usr/sbin/nft -f

# Dedicated table instead of 'flush ruleset': a global flush also wipes tables
# owned by other software (CrowdSec bouncer, podman, libvirt...) on every reload
# and silently disables them.
add table inet hobiri
delete table inet hobiri

table inet hobiri {
    chain input {
        type filter hook input priority 0; policy drop;

        # Drop invalid connections
        ct state invalid drop

        # Allow loopback
        iif lo accept

        # Allow established connections
        ct state established,related accept

        # Allow ICMP with rate limiting
        ip protocol icmp icmp type { echo-request, echo-reply } limit rate 10/second accept
        ip6 nexthdr icmpv6 icmpv6 type { echo-request, echo-reply } limit rate 10/second accept
        $NFT_ND_RULE

        # Allow SSH, rate limited PER SOURCE ADDRESS (a global limit would let one
        # attacker lock every administrator out)
        tcp dport $SSH_PORT ct state new meter ssh_new4 { ip saddr timeout 1m limit rate 10/minute burst 20 packets } accept
        tcp dport $SSH_PORT ct state new meter ssh_new6 { ip6 saddr timeout 1m limit rate 10/minute burst 20 packets } accept

        # Allow HTTP/HTTPS
        tcp dport { 80, 443 } accept

        # Log dropped packets (uncomment if needed)
        # log prefix "[nftables] Dropped: " level info
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF

log_info "Validating nftables configuration..."

if nft -c -f /etc/nftables/hobiri-security.nft; then
    log_success "nftables configuration is valid"
else
    log_error "nftables configuration validation failed"
    exit 1
fi

# Ensure /etc/sysconfig/nftables.conf exists
touch /etc/sysconfig/nftables.conf

# Append include line if not already present
if ! grep -Fxq 'include "/etc/nftables/hobiri-security.nft"' /etc/sysconfig/nftables.conf; then
    echo 'include "/etc/nftables/hobiri-security.nft"' >> /etc/sysconfig/nftables.conf
    log_info "Appended include line to /etc/sysconfig/nftables.conf"
else
    log_info "Include line already present in /etc/sysconfig/nftables.conf"
fi

# Set proper permissions and enable nftables
chmod 755 /etc/nftables/hobiri-security.nft
systemctl enable --now nftables
# enable --now does not re-read the file when the service is already active.
# Reload (not restart: the unit's ExecStop would flush every table).
systemctl reload nftables
log_success "nftables firewall configured and enabled"

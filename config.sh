# config.sh - Configuration file for Rocky Linux hardening script

USER_NAME="admin"               # Username
USER_GROUP=$USER_NAME           # User group
USER_HOME="/home/$USER_NAME"    # User home directory
USER_PUB_KEY=""                 # SSH public key for user (optional)
IPV6="0"                        # Set to "1" to enable IPv6
SSH_PORT="2222"                 # Default SSH port
SSH_USERS_GROUP="ssh-users"     # Group for SSH users
SFTP_USERS_GROUP="sftp-users"   # Group for SFTP users
#UNPRIVILEGED_PORT_START="80"   # Unprivileged port start (default: 80)
#INCUS_BRIDGES="incusbr0"       # Incus bridge(s), space separated. Empty (default) = no Incus support.
                                # When set, step 04 enables IP forwarding and step 08 opens the
                                # firewall for the bridge(s). Written by extras/incus.sh.
#INCUS_ISOLATED_PREFIX="br-"    # Prefix of Incus bridges that must never reach each other (one per
                                # worker): "br-" matches br-a, br-b... They may reach the host
                                # (DHCP/DNS) and the internet, nothing else. Must not match a bridge
                                # listed in INCUS_BRIDGES. Empty (default) = none.

# Logging
# Exported so every step (a separate process) shares one timestamp: a single log
# file and a consistent suffix for backups.
export TIMESTAMP="${TIMESTAMP:-$(date +%Y%m%d_%H%M%S)}"
export LOGFILE="/var/log/rocky-hardening-$TIMESTAMP.log"
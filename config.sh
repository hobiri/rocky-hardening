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

# Optional: extras/clamav-maldet.sh (ClamAV + Linux Malware Detect)
#MALDET_EMAIL=""                            # Alert address (needs a working MTA). Empty: no email
#MALDET_QUARANTINE="0"                      # "1" moves detected files to quarantine (default: alert only)
#MALDET_SCAN_PATHS="/var/sftp"             # Scanned daily in addition to maldet's web dirs (/var/www, public_html)
#CLAMAV_DAEMON="auto"                       # auto: clamd only with >= 2 GB RAM, "1" always, "0" never

# Logging
# Exported so every step (a separate process) shares one timestamp: a single log
# file and a consistent suffix for backups.
export TIMESTAMP="${TIMESTAMP:-$(date +%Y%m%d_%H%M%S)}"
export LOGFILE="/var/log/rocky-hardening-$TIMESTAMP.log"
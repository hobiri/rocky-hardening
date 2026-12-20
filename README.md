# Hobiri Security Hardening Script - Rocky Linux 10 edition

This script provides comprehensive security hardening for Rocky Linux 10 servers based on industry best practices and security guidelines.

## Features

### 🔒 Core Security Hardening
- **System Updates**: Automatic security updates configuration
- **Kernel Security**: Secure boot parameters and kernel hardening
- **User Management**: Secure user creation with strong password policies
- **SSH Hardening**: Comprehensive SSH security configuration
- **Firewall**: nftables-based firewall with service-specific rules
- **SELinux**: Enforcing mode with security-focused boolean settings
- **System Auditing**: Comprehensive audit trail configuration

### 🛡️ Advanced Security Features
- **CrowdSec Integration**: Modern intrusion prevention system
- **Password Policies**: Strong password requirements and aging
- **PAM Security**: Account lockout and password history
- **File System Security**: Secure permissions and mount options
- **Network Security**: IP spoofing protection and attack mitigation
- **Service Hardening**: Disable unnecessary services and protocols

### 📊 Monitoring & Compliance
- **Security Monitoring**: Automated compliance checking
- **Audit Logging**: Comprehensive system activity logging
- **Incident Response**: Evidence collection toolkit
- **Reporting**: Regular security status reports

## Quick Start

### Prerequisites
- Rocky Linux 9 server with root access
- Internet connection for package installation
- Basic understanding of Linux system administration

### Installation

1. **Download the script:**
```bash
curl -O https://raw.githubusercontent.com/hobiri/rocky-hardening/main/install.sh
chmod +x install.sh
./install.sh            # latest release, or pin one: ./install.sh 1.10.6
```

2. **Run with default settings:**
```bash
./rocky-hardening.sh
```

3. **Run with custom user:**
```bash
./rocky-hardening.sh -u myuser -g mygroup
```

## Configuration Options

### Command Line Arguments

| Option | Description | Default |
|--------|-------------|---------|
| `-n, --name` | Custom name for new user | `admin` |
| `-g, --group` | Custom group for new user | Same as username |
| `-p, --port` | SSH port | 2222 |
| `-i, --ipv6` | Enable IPv6 (default disabled) | - |
| `-h, --help` | Show help message | - |

### Default Configuration

- **SSH Port**: 2222 (configurable in script)
- **SSH Groups**: 
  - `ssh-users` (full SSH access)
  - `sftp-users` (SFTP-only access)
- **Firewall**: nftables with HTTP(80), HTTPS(443), SSH(2222)
- **Security Updates**: Automatic installation enabled

## What the Script Does

### 1. System Updates & Base Configuration
- Updates all system packages
- Configures automatic security updates
- Sets up DNF automatic with security-only updates

### 2. User Management
- Creates new unprivileged user with sudo access
- Generates secure random password
- Adds user to appropriate groups
- Configures passwordless sudo access

### 3. Kernel Hardening
- Enables audit subsystem
- Restricts kernel pointer access
- Disables kexec and unprivileged BPF
- Enables ASLR and other memory protections

### 4. Network Security
- Configures IP spoofing protection
- Disables IPv6 (if not needed)
- Enables SYN cookies and TCP hardening
- Sets up secure sysctl parameters

### 5. SSH Security
- Changes SSH port to 2222
- Disables root login and password authentication
- Configures secure ciphers and key exchange
- Sets up user group restrictions
- Implements SFTP chroot for SFTP-only users

### 6. Firewall Configuration
- Replaces firewalld with nftables
- Implements default-deny policy
- Allows only necessary services
- Rate limits SSH connections
- Logs dropped packets (optional)

### 7. CrowdSec Integration (Replaces fail2ban)
- Installs CrowdSec intrusion prevention
- Configures nftables bouncer

### 8. SELinux Hardening
- Enforces SELinux in enforcing mode
- Disables dangerous booleans
- Configures SSH port in SELinux context

### 9. System Auditing
- Configures comprehensive audit rules
- Monitors critical file changes
- Tracks user activities and system calls
- Logs security-relevant events

## Extras

Optional helper scripts that are **not** executed by `rocky-hardening.sh`.

### Rocky Linux 10 SIG Core Infra repository

```bash
sudo ./extras/sig-core-repo.sh
```

Adds the `rocky-core-infra` repository to `/etc/yum.repos.d/rocky-core-infra.repo`,
imports its GPG key, and refreshes the repository metadata.

### ClamAV and Linux Malware Detect (maldet)

```bash
sudo ./extras/clamav-maldet.sh
```

Installs the malware scanners and **nothing else**. It is not hardening in the strict sense, so it is
not part of the main run. Works on Rocky Linux 9 and 10.

- **No daemon, no cron job.** Nothing is enabled, started or scheduled, and no configuration is changed.
  maldet's own installer enables a systemd service and creates four cron jobs (daily scan, 6-hourly
  signature update, weekly watchdog, a 5-minute helper); the script removes them right after the install.
  Re-running it on an installed version does not touch the system again.
- **ClamAV** from EPEL (`clamav`, `clamav-freshclam`: the `clamscan` and `freshclam` commands). There is no
  `clamd`, and `clamav-freshclam.service` stays disabled. EPEL is added and CRB is enabled to satisfy
  dependencies.
- **maldet** from the GitHub release, installed only if its SHA-256 matches the value pinned in the script
  (set `MALDET_VERSION` and `MALDET_SHA256` in `config.sh` to use another release). The
  `maldetect-current` archive of rfxn.com is deliberately not used: its published checksum did not match
  the file. maldet's installer downloads the malware signatures once while installing.

Everything is then run by hand:

```bash
sudo freshclam                  # update the ClamAV signatures
sudo maldet -u                  # update the maldet signatures
sudo maldet -a /var/sftp        # scan a path (add -b to run in background)
sudo tail /var/log/maldet/event_log   # detections
```

Without cron, signatures are never refreshed on their own: update them before each scan.

### Incus (system containers and VMs)

```bash
sudo ./extras/incus.sh                       # containers
sudo INCUS_VMS=1 ./extras/incus.sh           # containers and virtual machines
sudo INCUS_PRESEED=my-preseed.yaml ./extras/incus.sh   # custom init, see the guide
```

Installs [Incus](https://linuxcontainers.org/incus/) and makes it work on a hardened host. Two of the
hardening defaults get in its way (IP forwarding is off, and the firewall drops forwarded and bridge
traffic), so the script also sets `INCUS_BRIDGES` in `config.sh` and re-applies steps 04 and 08. Both steps
are unchanged when `INCUS_BRIDGES` is empty (the default), so existing installations behave exactly as
before. Full guide, options and troubleshooting: **[docs/INCUS.md](docs/INCUS.md)**.

## Post-Installation Steps

### 1. Verify SSH Access
**CRITICAL**: Test SSH connectivity before rebooting!

```bash
# From another terminal/machine
ssh -p 2222 username@server-ip
```

### 2. Add Users to SSH Groups
```bash
# For full SSH access
sudo usermod -aG ssh-users username

# For SFTP-only access
sudo usermod -aG sftp-users username
```

### 3. Configure SSH Keys
```bash
# Generate SSH key pair
ssh-keygen -t ed25519 -C "user@domain.com"

# Copy public key to server
ssh-copy-id -p 2222 username@server-ip
```

### 4. System Reboot
```bash
sudo reboot
```

## File Locations

### Configuration Files
- **SSH config**: `/etc/ssh/sshd_config.d/50-hobiri-security.conf`
- **nftables rules**: `/etc/nftables/main.nft`
- **Security limits**: `/etc/security/limits.d/50-{username}.conf`
- **Sysctl security**: `/etc/sysctl.d/50-hobiri-security.conf`
- **Audit rules**: `/etc/audit/rules.d/security.rules`

### Log Files
- **Hardening log**: `/var/log/rocky-hardening-YYYYMMDD_HHMMSS.log`
- **Security compliance**: `/var/log/security-compliance-YYYYMMDD.log`
- **SSH logs**: `/var/log/secure`
- **Audit logs**: `/var/log/audit/audit.log`

### Scripts
- **Compliance check**: `/usr/local/bin/security-compliance-check.sh`

## Security Features Detail

### Password Policy
- Minimum length: 14 characters
- Requires 4 character classes
- Maximum repeat: 2 characters
- Password history: 24 passwords
- Password aging: 90 days max, 7 days min

### SSH Security
- **Port**: 2222 (non-standard)
- **Authentication**: Key-based only
- **Root access**: Disabled
- **Group restrictions**: ssh-users and sftp-users only
- **Rate limiting**: 3 attempts per minute
- **Encryption**: Modern ciphers only

### Firewall Rules
```bash
# View current nftables rules
sudo nft list ruleset

# Check rule statistics
sudo nft list table inet filter -a
```

### CrowdSec Management
```bash
# Check CrowdSec status
sudo systemctl status crowdsec

# View active decisions
sudo cscli decisions list

# Check bouncer status
sudo systemctl status crowdsec-firewall-bouncer
```

## Monitoring & Maintenance

### Daily Checks
- Review authentication logs: `sudo journalctl -u sshd -f`
- Check CrowdSec decisions: `sudo cscli metrics`
- Monitor system resources: `htop` or `top`

### Weekly Tasks
- Run compliance check: `sudo /usr/local/bin/security-compliance-check.sh`
- Review audit logs: `sudo aureport --summary`
- Check for updates: `sudo dnf check-update --security`

### Monthly Tasks
- Review user accounts and permissions
- Audit sudo usage: `sudo grep sudo /var/log/secure`
- Check file integrity: `sudo rpm -Va`

## Troubleshooting

### SSH Connection Issues
1. **Cannot connect on port 2222**:
   ```bash
   # Check if SSH is running
   sudo systemctl status sshd
   
   # Check firewall rules
   sudo nft list table inet filter
   
   # Check SELinux context
   sudo semanage port -l | grep ssh
   ```

2. **Permission denied**:
   ```bash
   # Check user groups
   groups username
   
   # Check SSH configuration
   sudo sshd -T | grep -i allowgroups
   ```

### Firewall Issues
1. **Service not accessible**:
   ```bash
   # Check nftables status
   sudo systemctl status nftables
   
   # View rules
   sudo nft list ruleset
   
   # Test rule syntax
   sudo nft -c -f /etc/nftables/main.nft
   ```

2. **CrowdSec bouncer not working**:
   ```bash
   # Check bouncer logs
   sudo journalctl -u crowdsec-firewall-bouncer
   
   # Verify API key
   sudo cscli bouncers list
   ```

### SELinux Issues
1. **SELinux denials**:
   ```bash
   # Check for denials
   sudo ausearch -m avc -ts recent
   
   # Generate policy
   sudo audit2allow -a
   
   # Check SELinux status
   sudo sestatus
   ```

2. **`Permission denied (publickey)` when the user's home is outside `/home`** (e.g. `USER_HOME="/srv/myuser"`):

   The default SELinux policy labels `/srv/...` as `var_t`, so sshd is not allowed to read
   `authorized_keys` even though permissions and ownership are correct. The script registers the
   right labels in step 2; if the key still gets rejected (or the user was created by hand):
   ```bash
   # Symptom: the label is var_t instead of ssh_home_t
   ls -Z /srv/myuser/.ssh/authorized_keys

   # Fix (dots in the path must be escaped, the rule is a regex)
   sudo semanage fcontext -a -t ssh_home_t "/srv/myuser/\.ssh(/.*)?"
   sudo restorecon -Rv /srv/myuser/.ssh

   # Confirm the denial was SELinux
   sudo ausearch -m avc -ts recent | grep ssh
   ```
   `semanage` comes from `policycoreutils-python-utils`. Releases up to 1.10.4 installed it
   only in step 3, after the user was created, so on minimal images the label was silently
   left wrong; re-running the script on the same host now fixes it.

## Security Considerations

### ⚠️ Important Warnings
- **Always test SSH access** before rebooting
- **Keep backup access method** available (console/IPMI)
- **Document all changes** for compliance
- **Test restore procedures** regularly

### 🔍 Security Notes
- Script creates backups of modified files with timestamps
- All actions are logged to `/var/log/rocky-hardening-*.log`
- Some changes require system reboot to take effect

### 📋 Compliance
This hardening script addresses requirements from:
- CIS (Center for Internet Security) benchmarks
- NIST Cybersecurity Framework
- STIG (Security Technical Implementation Guide) recommendations
- Common security best practices

## Customization

### Adding Custom nftables Rules
Edit `/etc/nftables/main.nft` after script execution:
```bash
# Add custom rules before the log/drop section
tcp dport 8080 accept  # Example: Allow port 8080
```

### Custom Security Limits
Add to `/etc/security/limits.d/50-{username}.conf`:
```bash
# Example: Limit max processes for specific user
myuser hard nproc 500
```

## Support & Contributing

### Getting Help
- Check the troubleshooting section above
- Review log files for error messages
- Ensure all prerequisites are met

### Contributing
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

### Reporting Issues
- Include system information (`uname -a`, `cat /etc/os-release`)
- Provide relevant log file excerpts
- Describe expected vs actual behavior
- Include steps to reproduce

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Changelog

### Unreleased
- New extra `extras/incus.sh` and guide `docs/INCUS.md`; optional `INCUS_BRIDGES` setting in `config.sh` (steps 04 and 08, no change when empty)

### Version 1.10
- Rocky Linux 10 compatibility

### Version 1.0
- Initial release
- Core hardening features
- nftables firewall
- CrowdSec integration
- Comprehensive SSH hardening
- SELinux enforcement
- System auditing

---

**Remember**: Security is an ongoing process. Regularly review and update your security configuration based on new threats and organizational requirements.

# Running Incus on a hardened Rocky Linux host

[Incus](https://linuxcontainers.org/incus/) runs system containers and virtual machines. This guide
explains how to install it on a host hardened with this project, what the installer changes, and what
to know about security and troubleshooting. Supported: Rocky Linux 9 and 10.

## Quick start

```bash
# 1. Harden the host first (as usual), then:
cd rocky-hardening-<version>
sudo ./extras/incus.sh                 # containers only
sudo INCUS_VMS=1 ./extras/incus.sh     # containers and VMs (installs qemu-kvm)

# 2. Launch something
sudo incus launch images:rockylinux/10 c1
sudo incus list
sudo incus exec c1 -- ping -c1 rockylinux.org
```

`extras/incus.sh` is **not** run by `rocky-hardening.sh`. It can be run before or after the hardening:
whichever runs second picks up the Incus settings (see [How it fits with the hardening](#how-it-fits-with-the-hardening)).

### Options

Environment variables, set on the command line (`sudo INCUS_VMS=1 ./extras/incus.sh`):

| Variable | Default | Meaning |
|----------|---------|---------|
| `INCUS_VMS` | `0` | `1` also installs `qemu-kvm` (and `incus-agent` if packaged) so VMs can run |
| `INCUS_INIT` | `1` | `1` initializes Incus if it is not initialized yet (`--minimal`, or the preseed below). Use `0` to initialize by hand |
| `INCUS_PRESEED` | empty | Path of a YAML preseed file: Incus is initialized with `incus admin init --preseed` instead of `--minimal` |
| `INCUS_ADD_USER` | `0` | `1` adds `USER_NAME` (from `config.sh`) to `incus-admin`. See [Access control](#access-control) |
| `INCUS_BRIDGE_NAME` | auto | Bridge(s) opened in the firewall, space separated. Default: every managed bridge found after the init, else `incusbr0` |

The script is idempotent: running it again is safe.

## Custom initialization with a preseed

For non-default storage, subnets or several networks, give the script a
[preseed](https://linuxcontainers.org/incus/docs/main/howto/initialize/#non-interactive-configuration):

```bash
cp extras/incus-preseed.example.yaml my-preseed.yaml && chmod 600 my-preseed.yaml
vi my-preseed.yaml
sudo INCUS_PRESEED=$PWD/my-preseed.yaml ./extras/incus.sh
```

- The preseed is applied **only if Incus is not initialized yet** (no storage pool and no `incusbr0`).
  On an initialized server the script skips it and says so; change an existing setup with the `incus`
  commands instead.
- Every managed bridge the preseed creates is detected and opened in the firewall. To open only some,
  set `INCUS_BRIDGE_NAME="br-a br-b"`.
- Do not put `core.https_address` in the preseed unless you also open that port in step 08: the
  firewall would block it, and exposing the API is a deliberate decision (see
  [Access control](#access-control)).
- A preseed can contain secrets; the script warns if the file is world-readable.
- The example file [`extras/incus-preseed.example.yaml`](../extras/incus-preseed.example.yaml) is
  equivalent to `--minimal`, with a fixed subnet.

## What the script does

1. **Packages.** Adds EPEL, then the community COPR `neelc/incus` (the Incus RPMs are not in EPEL; the COPR
   is a community project, not an official Incus or Rocky repository). On Rocky 10 the repo file is
   downloaded directly, because `dnf copr enable` does not work there. Installs `incus`, `incus-tools`,
   and `incus-selinux` when available.
2. **subuid/subgid.** Adds `root:1000000:1000000000` to `/etc/subuid` and `/etc/subgid` if root has no entry,
   which unprivileged containers need.
3. **Kernel tuning.** Writes `/etc/sysctl.d/91-hobiri-incus.conf` with the values from the Incus
   production-setup guide (inotify, keyring, ARP/NDP table size, `vm.max_map_count`...). None of these keys
   are set by the hardening, so nothing is overridden.
4. **Service.** Enables and restarts `incus.socket` and `incus.service`, then (default) runs
   `incus admin init --minimal` (or `--preseed`, see above): a `dir` storage pool in `/var/lib/incus`, a NAT bridge `incusbr0`, and the
   local unix socket only. **Nothing listens on the network.** IPv6 on the bridge is turned off unless
   `IPV6="1"` in `config.sh`.
5. **Hardening integration.** Sets `INCUS_BRIDGES="incusbr0"` in `config.sh` (a backup is kept) and
   re-runs `steps/04-system-limits.sh` and `steps/08-nft-firewall-configuration.sh`.

## How it fits with the hardening

Without changes, the hardened host breaks Incus networking in two ways:

| Hardening default | Effect on Incus | Handled by `INCUS_BRIDGES` |
|-------------------|-----------------|----------------------------|
| `net.ipv4.ip_forward = 0` (step 04) | Containers cannot reach anything beyond the host | Step 04 writes `1` (and IPv6 forwarding `1`) |
| nftables `input` policy `drop` (step 08) | Containers get no DHCP or DNS from the bridge | Step 08 accepts ICMP/ICMPv6, UDP 53/67/547 and TCP 53 **from the bridge only** |
| nftables `forward` policy `drop` (step 08) | No traffic routed to or from containers | Step 08 accepts traffic from the bridge, replies to it, and DNAT'ed traffic to it (Incus port forwards and proxy devices) |

Why the rules live in the hardening's own table: nftables evaluates every base chain on a hook, and a
packet is dropped if **any** of them drops it. Incus's own accept rules (table `inet incus`) therefore
cannot override the host's `policy drop`; the host ruleset has to allow the bridge itself.

### The `INCUS_BRIDGES` setting

In `config.sh`:

```bash
INCUS_BRIDGES="incusbr0"          # space separated, e.g. "incusbr0 incusbr1"
```

- **Empty or unset (default): behaviour is identical to previous versions.** Existing installations and
  `config.sh` files without the setting need no change; the generated sysctl and nftables files are the same.
- Set it **before** running the hardening, or let `extras/incus.sh` set it, and re-running the whole
  hardening later keeps Incus working.
- If you create more bridges (`incus network create`), add their names and re-run step 08:
  `sudo ./steps/08-nft-firewall-configuration.sh` (and step 04 if forwarding was off).
- Names are matched at packet time (`iifname`), so the ruleset loads fine at boot even though the bridge
  only appears when Incus starts.

### Isolated bridges (one per worker): `INCUS_ISOLATED_PREFIX`

`INCUS_BRIDGES` lists bridges by exact name and lets them all reach each other through the host
(the first matching `accept` wins, whatever the output interface). To give each worker or tenant its own
network that **cannot** reach the others, use a name prefix instead:

```bash
INCUS_ISOLATED_PREFIX="br-"       # matches br-tzk, br-cnm, ...
```

- Any bridge whose name starts with the prefix is isolated: it can reach the host (DHCP, DNS, ICMP) and
  the internet, receives replies and DNAT'ed (port forward) traffic, and **nothing else**. Traffic between
  two isolated bridges, or between an isolated bridge and a bridge in `INCUS_BRIDGES`, is dropped (the drop
  rules come first in the forward chain).
- New bridges that match the prefix work **immediately**, with no change to the firewall and no
  re-run of step 08 (the match is a name wildcard evaluated at packet time).
- Set it in `config.sh` before creating the bridges. Step 04 enables forwarding when either
  `INCUS_BRIDGES` or `INCUS_ISOLATED_PREFIX` is set.
- A bridge listed in `INCUS_BRIDGES` must **not** start with the prefix: step 08 stops with an error.
  `extras/incus.sh` leaves prefixed bridges out of the list it writes automatically.
- Choose the prefix with care: **Docker names its bridges `br-<hash>`**, so `br-` would also match them.
  Use something like `wk-` on hosts that also run Docker. At most 10 characters, letters, digits, `_.-`.
- Empty (default): no extra rules, ruleset identical to previous versions.
- Isolation applies to routed (IP) traffic between bridges. Instances in the *same* bridge can still
  talk to each other; use Incus network ACLs or one bridge per worker for that.

Traffic from containers **to the host** is limited to DHCP, DNS and ICMP. Containers cannot reach host
services such as SSH or HTTP through the bridge unless you add rules for them.

## Access control

- **`root`** and members of the **`incus-admin`** group have full control of Incus. This is
  **root-equivalent**: such a user can start a privileged container that mounts the host filesystem.
  `INCUS_ADD_USER` is therefore off by default; the `sudo` user created by the hardening can use
  `sudo incus ...`.
- Do not expose the Incus API on the network (`core.https_address`) unless you need it. If you do,
  the port must be opened in step 08 (it is not by default); use client certificates or OIDC.
- Prefer unprivileged containers (the default). Avoid `security.privileged=true`.

## Virtual machines

`INCUS_VMS=1` installs `qemu-kvm`. Requirements and caveats:

- The host needs hardware virtualization (`ls /dev/kvm`). On a cloud VPS this means nested virtualization,
  which many providers do not offer.
- The hardening sets the SELinux boolean `deny_execmem` to `on` (step 11). If a VM fails to start with an
  AVC denial for `execmem`, check `sudo ausearch -m avc -ts recent`; relaxing it is a deliberate trade-off
  (`sudo setsebool -P deny_execmem off`), so decide per host.
- Create a VM with `incus launch images:rockylinux/10 v1 --vm`.

## Verifying

```bash
systemctl is-active incus                 # active
sudo incus network show incusbr0
sysctl net.ipv4.ip_forward                # 1
sudo nft list table inet hobiri | grep -i incus
sudo incus launch images:rockylinux/10 t1 && sudo incus exec t1 -- curl -sI https://rockylinux.org | head -1
sudo incus delete -f t1
```

## Troubleshooting

| Symptom | Check / fix |
|---------|-------------|
| Container has no IPv4 address | Firewall: `sudo nft list chain inet hobiri input` must contain the `iifname "incusbr0"` rules. If not, `INCUS_BRIDGES` is empty or the bridge has another name: set it in `config.sh`, re-run step 08 |
| Container has an address but no internet | `sysctl net.ipv4.ip_forward` must be `1`; check the `forward` chain and that Incus NAT is on (`incus network get incusbr0 ipv4.nat`) |
| Forwarding went back to `0` | Step 04 was run with `INCUS_BRIDGES` empty (for example an old `config.sh`). Set it and re-run step 04 |
| Rules disappear after `systemctl stop nftables` | The service flushes the **whole** ruleset on stop, including Incus's tables. Use `systemctl reload nftables`, or restart Incus afterwards: `systemctl restart incus` |
| Incus fails to start, AVC denials | `sudo ausearch -m avc -ts recent`; confirm `incus-selinux` is installed (`rpm -q incus-selinux`) |
| `newuidmap` / id map errors | `/etc/subuid` and `/etc/subgid` need `root:1000000:1000000000`; restart `incus.service` after fixing |
| "Too many open files" in containers | The sysctl file `91-hobiri-incus.conf` raises inotify limits; reboot or `sudo sysctl --system` |
| CrowdSec | Its nftables bouncer uses its own table and does not interfere. Containers are behind NAT, so bans apply to the host's addresses, not to container traffic |

## Uninstall

```bash
sudo systemctl disable --now incus.service incus.socket
sudo dnf remove incus incus-tools incus-selinux
sudo rm /etc/sysctl.d/91-hobiri-incus.conf
# Then empty INCUS_BRIDGES in config.sh and re-run steps 04 and 08 to restore the default rules.
# Instances and images are kept in /var/lib/incus: remove it only when you no longer need them.
```

## Notes and limits

- The Incus packages come from a third-party COPR; review it against your supply-chain policy. If you
  install Incus by other means, set `INCUS_BRIDGES` in `config.sh` yourself and re-run steps 04 and 08.
- This extra was written from the upstream documentation and has **not been tested on a Rocky
  Linux installation yet**. Try it on a disposable VM first.
- Sources: [Incus installation](https://linuxcontainers.org/incus/docs/main/installing/),
  [firewall guide](https://linuxcontainers.org/incus/docs/main/howto/network_bridge_firewalld/),
  [server settings](https://linuxcontainers.org/incus/docs/main/reference/server_settings/).

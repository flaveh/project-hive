# Install T-Pot on Ubuntu Server

This guide is written for **Ubuntu Server** and uses Bash commands.

> **Important version distinction:** the original HIVE team deployment recorded Ubuntu Server 24.04 LTS with T-Pot 24.04.1. T-Pot's current upstream installation page now lists Ubuntu 26.04 Live Server among its supported images. For a new installation, follow the current upstream supported-distro list and installer checks. Do not assume that the latest T-Pot `master` branch can still install on the historical Ubuntu 24.04 image.

## Read the upstream requirements first

T-Pot is an intentionally exposed honeypot platform. The current official resource table lists 16 GB RAM and 256 GB SSD as a rule of thumb for a Hive, and 8 GB RAM and 128 GB SSD for a Sensor. The original HIVE project used 16 GB RAM and 128 GB SSD with short log retention; that is a historical configuration, not the current upstream Hive recommendation. A working outbound internet connection is required during installation. A clean minimal server install is recommended; install SSH and do not install a desktop environment because of service/port conflicts.

- [Official T-Pot repository and installation guide](https://github.com/telekom-security/tpotce#installation)
- [Official system requirements and port information](https://github.com/telekom-security/tpotce#system-requirements)

## Before you install

- Use a dedicated VM or machine on a separated lab network, never a daily-use computer or a network containing sensitive personal devices.
- Do not store personal, school, business, or production data on the honeypot.
- Confirm written permission and the cloud-provider rules for running a public honeypot.
- Plan inbound restrictions for management access and outbound restrictions to reduce the chance that a compromised decoy can communicate with third parties.
- Set a spend/budget alert and a teardown plan. The original HIVE project stopped the VM outside collection windows.
- Keep console access available during installation. T-Pot changes SSH configuration; its upstream documentation says the SSH port is changed to TCP 64295.
- Review the upstream ports page and configure your cloud network security group/firewall before exposing the host. Do not expose the management UI or Elasticsearch API directly to the public internet.

## 1. Install Ubuntu Server

Use a currently supported Ubuntu Server image from the official Ubuntu download page and the T-Pot supported-distribution list. Choose a minimal Server install. Enable OpenSSH Server during setup so you have a remote management path. Do not install GNOME, KDE, or another desktop environment.

[Ubuntu Server downloads](https://ubuntu.com/download/server)

## 2. Update the operating system

Log in locally or using the SSH access you configured. Run:

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y git curl ca-certificates
sudo reboot
```

Reconnect after the system restarts.

## 3. Confirm there are no required-port conflicts

The T-Pot installer checks for services occupying ports it needs. You can inspect listening TCP/UDP sockets before proceeding:

```bash
sudo ss -lntup
sudo systemctl list-sockets
```

Do not blindly stop services. Identify what each service does and confirm it is safe to disable before changing your host.

## 4. Download the official T-Pot source

Run as your regular, non-root Ubuntu user. Do not prefix the installer with `sudo`:

```bash
cd "$HOME"
git clone https://github.com/telekom-security/tpotce.git
cd tpotce
```

For a new deployment, use the current stable upstream release and review its change notes. If reproducing the historical HIVE system, use the matching T-Pot release documented by the team and verify its supported OS separately.

## 5. Run the installer

Run the installer as the regular user:

```bash
./install.sh
```

Follow the interactive prompts. For a single-host deployment that runs honeypots and acts as the central endpoint, the upstream installation type is **Hive / Standard**. Read all prompts and warnings; provide the sudo password when requested. Check the installer output for errors and port conflicts.

The upstream installer can change host networking and SSH settings, install Docker, and configure a T-Pot system service. Its documented actions include moving SSH to TCP 64295 and, on some distributions, changing the public firewall zone target to ACCEPT. Exact actions depend on the Linux distribution and T-Pot release. Review the upstream installer before running it, and use your cloud network security group or external firewall to strictly limit management access.

## 6. Reboot and verify

After the installer finishes successfully:

```bash
sudo reboot
```

After reboot, reconnect using the SSH port reported by the installer (upstream documentation describes TCP 64295). Check the service and containers:

```bash
sudo systemctl status tpot --no-pager
sudo docker ps
```

If anything is unhealthy, use the install output and official troubleshooting documentation rather than guessing at firewall or port changes.

## 7. Secure access before using the dashboard

Keep the administrative web interface reachable only from an allow-listed management IP, VPN, or private tunnel. Keep Elasticsearch local/private; HIVE's original configuration accessed the Elasticsearch API on loopback. Use individual credentials and key-based SSH. Restrict outbound traffic at the cloud/network boundary and monitor cost/usage. Do not rely on a non-default port as an access-control mechanism.

## 8. Connect the HIVE ML pipeline

Once T-Pot is healthy and you have confirmed the local Elasticsearch version, follow [authorised lab integration](authorised-lab-integration.md). The original HIVE report used the Elasticsearch 9.3.5 bundled with its T-Pot build and pinned the Python client to major version 9. A different T-Pot release may bundle a different version; match the client to the server you actually run.

## Remove T-Pot

Use only the official uninstaller for the installed release and supported distribution. The upstream project documents `~/tpotce/uninstall.sh`; review its prompts and the official uninstall instructions before using it. Export only the data you are authorised to retain, then securely remove lab resources and verify that cloud charges stop.

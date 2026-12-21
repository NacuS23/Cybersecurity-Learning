# Day 85 — Wazuh server install and first-access hardening

21 December 2026. Guided lab procedure for deploying the Wazuh server VM. **Prepared, not yet executed.** The Day 84 host check is still pending, so no VM import, password change or dashboard access is claimed.

## Objective

Import the official Wazuh virtual machine, secure it on first access, and reach the Wazuh dashboard from the host PC. This becomes the server for the Windows agent on Day 86.

## 1. Lesson

**What changed in Wazuh 5.0.** The current official OVA is **Wazuh 5.0.0** (manager, indexer, dashboard and a preinstalled local agent). Two details differ from older guides:

| Topic | Wazuh 5.0 OVA behaviour |
| --- | --- |
| Default size | 8 cores, 16 GB RAM, 50 GB disk; up to 25 agents can run on **4 cores / 8 GB** |
| OS login | `wazuh-user` / `wazuh`, **expired on first login**, so a new password is forced |
| Dashboard `admin` password | Generated per VM and stored in a root-only file, not a shared default |
| SSH | Root login disabled; use `sudo -i`. FIPS mode: use RSA or ECDSA keys, not Ed25519 |

**Why verify the download.** A SIEM sees every security event in the lab. A tampered image would be a backdoor into it, so the OVA's SHA-512 hash is checked against the official `.sha512` file before import. Checking file integrity like this is an everyday SOC habit.

**Why the hardware clock matters.** SIEM investigations rely on accurate timestamps. Wazuh's documentation warns that without the UTC clock setting the VM's time can jump by your time-zone offset on first boot, which would misalign every event in a timeline.

## 2. Procedure (learner task, pending)

### 2.1 Download and verify (host PC)

1. Download `wazuh-5.0.0.ova` and its matching `.sha512` file from the official Wazuh virtual-machine documentation page.
2. Compute the hash in PowerShell and compare it with the `.sha512` file:

```powershell
Get-FileHash .\wazuh-5.0.0.ova -Algorithm SHA512 | Select-Object -ExpandProperty Hash
```

Hashes must match exactly (case does not matter). If they differ, delete the file and download it again.

### 2.2 Import into VirtualBox

1. **File > Import Appliance** → select the OVA.
2. Before **Finish**, set **CPU 4** and **RAM 8192 MB** unless the host has spare capacity for the 16 GB default.
3. With the VM powered off: **Display > Graphics Controller: VMSVGA** and **System > Motherboard > Hardware Clock in UTC Time: on**.

   CLI equivalent:
   ```powershell
   VBoxManage modifyvm "Wazuh v5.0.0 OVA" --graphicscontroller vmsvga --rtc-use-utc on
   ```
4. **Network > Adapter 1: Bridged Adapter**, so the host and the Day 86 Windows VM can reach the server. Do not create router port-forwards: the dashboard must never be exposed to the internet.

### 2.3 First boot and OS password

1. Start the VM. First start takes about 2–8 minutes.
2. Log in as `wazuh-user` / `wazuh`. When prompted, enter `wazuh` as the current password, then set a strong new one twice. You will be logged out; log in again.
3. Confirm first-start setup has finished:
   ```bash
   sudo systemctl status wazuh-starter
   ```
   "Unit wazuh-starter.service could not be found" is normal once setup has completed.
4. Record the VM's IP address:
   ```bash
   ip -4 addr
   ```

### 2.4 Dashboard access and admin password rotation

1. Read the generated admin password (displayed only on the VM console, never pasted into chat or the repo):
   ```bash
   sudo grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' /etc/wazuh-indexer/export/credentials.env | cut -d= -f2-
   ```
2. On the host, browse to `https://<VM_IP>` and log in as `admin`. A certificate warning is expected (self-signed lab certificate).
3. Rotate the admin password to one you control:
   ```bash
   sudo bash /usr/share/wazuh-indexer/tools/wazuh-passwords-tool.sh -u admin -p
   ```
   `-p` prompts twice without echoing. In an all-in-one deployment the tool updates the manager and dashboard keystores and restarts them.
4. Log out and log back in with the new password. Store it in a password manager.

### 2.5 Verify

| Check | Expected | Result |
| --- | --- | --- |
| OVA SHA-512 matches official hash | Match | _pending_ |
| VM resources | 4 cores / 8 GB (or default) | _pending_ |
| Graphics VMSVGA, clock UTC | Both set | _pending_ |
| `wazuh-user` password changed | Forced change completed | _pending_ |
| `wazuh-starter` finished | Unit not found / completed | _pending_ |
| Dashboard reachable from host | Login page at `https://<VM_IP>` | _pending_ |
| `admin` password rotated | New password works | _pending_ |
| Agents page | Local preinstalled agent visible | _pending_ |

## 3. Review questions (learner answers pending)

1. Why check the OVA's SHA-512 hash before importing it, and what does a mismatch tell you?
2. What could go wrong in an investigation if the VM clock jumps by the time-zone offset?
3. Why use Bridged or host-only networking for the lab rather than forwarding the dashboard port on your router?
4. The dashboard shows a browser certificate warning. Is this a security incident? What would make it one?
5. Why should the generated admin password never be pasted into a chat, screenshot or GitHub write-up?

## 4. Troubleshooting notes

| Symptom | Likely cause | Check |
| --- | --- | --- |
| VM window freezes on boot | Wrong graphics controller | Set VMSVGA with the VM off |
| VM will not start | Virtualisation disabled | Enable VT-x/AMD-V in BIOS/UEFI; check Hyper-V conflicts |
| Dashboard not reachable | Setup still running, or network mode | `systemctl status wazuh-starter`; confirm VM IP is on the host's network |
| Event times look hours off | Clock not in UTC | Enable Hardware Clock in UTC |

## Key learnings

- Verify the integrity of security tooling before deploying it.
- Remove or rotate default and generated credentials on first access.
- Keep SIEM management interfaces off the internet.
- Accurate time is a prerequisite for correlation.

## Evidence status

Procedure only. No download, import, login, password change or dashboard access has been performed or recorded. Credentials must never be committed; only redacted screenshots and pass/fail results will be added after the learner runs the lab.

## Next

**Day 86:** build a Windows test VM (or use the 8 GB fallback layout), install the Wazuh agent, enrol it with the manager, and confirm the first real Windows events arrive.

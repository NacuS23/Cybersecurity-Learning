# Day 84 - Wazuh home lab design and host check

Today I planned my home SOC lab and checked whether my own laptop can run it. The most important lesson was that **capacity planning comes before installation**: my RAM and processor are fine, but free disk space is the limit, and that changed the design.

The host check below is **real output from my computer**. Wazuh is not installed yet.

## What I wanted to find out

- What does each part of a Wazuh SIEM do?
- Can my laptop run a Wazuh server and a monitored Windows computer?
- If not, how should I change the design?

## How the lab fits together

| Component | What it does |
| --- | --- |
| Wazuh agent | Runs on the Windows computer and collects its logs |
| Wazuh manager | Receives the logs and applies detection rules |
| Wazuh indexer | Stores alerts so they can be searched |
| Wazuh dashboard | The web page used to search and investigate alerts |
| Sysmon | Adds detailed process, network and DNS events to the Windows logs |

## Practical - Check my laptop

I used these read-only PowerShell commands:

```powershell
(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB
Get-PSDrive -PSProvider FileSystem | Select Name,@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}
Get-CimInstance Win32_Processor | Select Name,NumberOfCores,NumberOfLogicalProcessors
Get-CimInstance Win32_ComputerSystem | Select HypervisorPresent
(Get-CimInstance Win32_Processor).VirtualizationFirmwareEnabled
```

### Actual results

| Check | Result | Enough for the lab? |
| --- | --- | --- |
| RAM | 15.7 GB | Yes, for one 8 GB virtual machine |
| Free disk (C:) | 34.2 GB | **No**, space must be freed first |
| Processor | Intel Core i7-13620H, 10 cores / 16 threads | Yes |
| HypervisorPresent | True | Yes |
| VirtualizationFirmwareEnabled | False | See below |

### Interpreting the results

The last two results look like they disagree. When Windows is already running a hypervisor, `VirtualizationFirmwareEnabled` can report `False` even though virtualisation is on. `HypervisorPresent: True` shows that a hypervisor is running, so virtualisation is available. **One field on its own would have given me the wrong answer.**

## Design decision

The Wazuh 5.0.0 virtual machine defaults to 8 cores, 16 GB RAM and a 50 GB disk. Its documentation allows 4 cores and 8 GB RAM for up to 25 agents.

My first plan used two virtual machines: a Wazuh server and a separate Windows computer. The second one would need roughly another 4 GB RAM and 40 GB disk, which does not fit. The revised plan is:

```text
[ My Windows laptop ]
   ├── Wazuh agent + Sysmon (collects real Windows logs)
   │         │
   │         ▼
   └── Virtual machine: Wazuh server
         manager -> indexer -> dashboard
```

- One virtual machine instead of two, set to 4 cores and 8 GB RAM.
- The agent runs on the laptop itself, so the lab uses real Windows events.
- Because this is my everyday computer, I will only run harmless tests on it and will not run malware or attack tools.

## Security considerations

- Change the default `wazuh-user` password at first login and rotate the dashboard `admin` password.
- Never expose the dashboard to the internet.
- Never commit passwords or unredacted personal logs to GitHub.

## What I learned

- A SIEM separates collection (agent), detection (manager), storage (indexer) and investigation (dashboard).
- Check resources before installing. A SIEM that runs out of disk or memory can lose data.
- Compare more than one piece of evidence before drawing a conclusion, as with the two virtualisation results.

## Next

Free up disk space, then [Day 85: install the Wazuh server](../day-85-wazuh-server-install/README.md).

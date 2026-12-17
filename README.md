# Real-Time SOC Threat Detection & SIEM Log Analysis Lab
**Wazuh SIEM, Microsoft Sysmon, Kali Linux – L1 SOC Home Lab**  
GitHub: https://github.com/rohanpatil311/wazuh-siem-soc-lab

## SUMMARY
A hands-on L1 SOC home lab built in Oracle VirtualBox to simulate a network-based SMB brute-force attack, ingest endpoint telemetry using Wazuh and Sysmon, correlate alerts, and perform log triage mapped to the MITRE ATT&CK framework.

## LAB ARCHITECTURE
- **Host Endpoint (Monitored Target):** Windows 11 (`win11-host`, Agent ID 001) – `192.168.56.1`
- **SIEM Server (Log Ingestion & Alerting):** Ubuntu Server (`Wazuh-SIEM-Server`) – `192.168.56.104`
- **Attacker VM (Attack Simulation):** Kali Linux – `192.168.56.103`
- **Hypervisor (Virtualization & Networking):** Oracle VirtualBox (Host-Only Network `192.168.56.0/24`)
- **Telemetry:** Wazuh Agent, Microsoft Sysmon, Windows Security Event Logs

## OBJECTIVES
- Deploy a centralized Wazuh SIEM server on Ubuntu and enroll a Windows 11 endpoint.
- Ingest high-fidelity endpoint telemetry from Sysmon and Windows Security logs.
- Simulate an SMB credential brute-force attack from Kali Linux.
- Detect, investigate, and triage Event ID `4625` logon failures and correlated Rule `60204` alerts.
- Map detected attack activity to MITRE ATT&CK `T1110` (Brute Force).

## WALKTHROUGH & KEY FINDINGS

### 1. Active Wazuh Endpoint
Verified that the Windows 11 host agent (`win11-host`, Agent ID 001) is connected and reporting as Active to the Wazuh Manager.

![Active Wazuh Endpoint](screenshots/01-wazuh-agent-active.png)

### 2. Sysmon Telemetry Ingestion
Confirmed real-time telemetry flowing into Threat Hunting → Events filtered by `data.win.system.providerName: "Microsoft-Windows-Sysmon"`, capturing endpoint discovery and system activity.

![Sysmon Telemetry Ingestion](screenshots/02-sysmon-events.png)

### 3. Reconnaissance & SMB Attack Simulation (Kali Linux)
Performed network reachability checks and an Nmap scan from Kali Linux (`192.168.56.103`), identifying SMB ports (`135/tcp`, `139/tcp`, `445/tcp`) open on `192.168.56.1`, followed by repeated failed SMB authentication attempts returning `NT_STATUS_LOGON_FAILURE`.

![Kali Linux Nmap Scan](screenshots/03-kali-nmap-scan.jpg)

### 4. Detection Overview (Event ID 4625)
Filtered Wazuh events for `data.win.system.eventID: 4625`, revealing repeated individual logon failures (Rule `60122`, Level 5) correlated into a high-severity alert (Rule `60204`, Level 10 – *Multiple Windows Logon Failures*).

![Event ID 4625 Overview](screenshots/04-event-4625-overview.png)

### 5. L1 SOC Alert Triage
- **Target Host:** `win11-host` (`192.168.56.1`)
- **Source IP / Port:** `192.168.56.103` / `49754`
- **Logon Type:** `3` (Network Logon)
- **Authentication Package:** `NTLM (NtLmSsp)`
- **Status / SubStatus:** `0xc000006d` / `0xc0000064` (Unknown user / bad username)
- **Correlated Alert:** Rule `60204` (Level 10) at `Dec 17, 2026 @ 11:06:27.131`

![Event 4625 Details](screenshots/05-event-4625-kali-details.png)

![Rule 60204 MITRE](screenshots/06-rule-60204-mitre.png)

### 6. MITRE ATT&CK Mapping
Verified that Rule `60204` automatically maps to the **Credential Access** tactic under **MITRE ATT&CK T1110 (Brute Force)**.

![MITRE ATT&CK T1110](screenshots/07-mitre-t1110.png)

## KEY TAKEAWAYS & RECOMMENDED MITIGATIONS
- **Account Lockout & Monitoring:** Enforce Windows account lockout thresholds and monitor for spikes in Event ID `4625` with Logon Type `3`.
- **Network Segmentation:** Restrict SMB (`445/tcp`) exposure using Windows Firewall rules and limit access strictly to required hosts.
- **Automated Response:** Configure Wazuh Active Response to temporarily block repeat offending source IPs after correlated Rule `60204` triggers.
- **Authentication Hardening:** Disable legacy NTLMv1/unnecessary NTLM authentication where possible and enforce strong password policies.

## TOOLS & TECHNOLOGIES
Wazuh SIEM, Sysmon, Oracle VirtualBox, Ubuntu Server, Kali Linux, Nmap, Windows Event Viewer, MITRE ATT&CK

## RESUME BULLET
> Deployed a virtualized Wazuh SIEM lab in Oracle VirtualBox to ingest Windows 11 and Sysmon telemetry, simulate SMB brute-force attacks from Kali Linux, and triage Event ID 4625 / Rule 60204 alerts mapped to MITRE ATT&CK T1110.

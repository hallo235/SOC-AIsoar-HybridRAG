# Wazuh Demo Alerts Export

| Field | Value |
| :--- | :--- |
| Exported at | 2026-11-11 00:14:26 +0700 |
| Time window (VM 3 local time) | `2026-11-11T00:09:45` -> `2026-11-11T00:13:45` |
| Agents | `lab-win-client,lab-web-target` |
| Minimum rule level | 3 |
| Wazuh version | v4.8.2 |
| Total alerts | 43 |

## Lab environment

| Host | IP | Role |
| :--- | :--- | :--- |
| VM 1 Kali Linux | `192.168.1.10` | **Attacker** |
| VM 2 Ubuntu (`lab-web-target`) | `192.168.1.20` | ModSecurity CRS v4 WAF + DVWA, Wazuh agent |
| VM 3 Ubuntu (`lab-wazuh-server`) | `192.168.1.30` | Wazuh manager / indexer / dashboard |
| VM 4 Windows 10 (`lab-win-client`) | `192.168.1.40` | Endpoint: Wazuh agent + Sysmon |

## Labels (`ground_truth` field added to every alert)

| Label | Scenario | Meaning |
| :--- | :--- | :--- |
| `true_positive` | `web_attack_waf` | Rules 100100-100110: web attacks from the attacker, blocked by the WAF |
| `true_positive` | `smb_bruteforce` | Rules 100200/100201: SMB brute-force from the attacker; 100201 triggered Active Response (Windows Firewall block) |
| `true_positive` | `post_exploitation_simulation` | Rules 100202-100213 or events of the simulated account `lab-backdoor`: user creation, admin group add, encoded PowerShell, discovery, mimikatz-like command line |
| `true_positive` | `attacker_ip_activity` | Built-in Wazuh rules matching traffic from `192.168.1.10` |
| `benign` | `background` | Everything else: normal OS/agent activity during the window |

> Labels are assigned automatically by rule ID / source IP / test markers. Review borderline alerts manually before using them as an evaluation set.

### Count by label

| Label | Scenario | Alerts |
| :--- | :--- | ---: |
| `benign` | `background` | 15 |
| `true_positive` | `post_exploitation_simulation` | 14 |
| `true_positive` | `smb_bruteforce` | 14 |

### Count by rule

| Rule ID | Level | Count | Label | Description (first occurrence) |
| :---: | :---: | ---: | :--- | :--- |
| 60109 | 8 | 1 | `true_positive` | User account enabled or created. |
| 60110 | 8 | 1 | `true_positive` | User account changed. |
| 60111 | 8 | 1 | `true_positive` | User account disabled or deleted. |
| 60154 | 12 | 1 | `benign` | Administrators group changed. |
| 60160 | 5 | 2 | `benign` | Domain users group changed. |
| 60170 | 5 | 2 | `benign` | Users group changed. |
| 92004 | 4 | 2 | `benign` | Powershell process spawned Windows command shell instance |
| 92043 | 10 | 1 | `benign` | Netsh used to add firewall rule |
| 92052 | 4 | 1 | `benign` | Windows command prompt started by an abnormal process |
| 92057 | 12 | 1 | `benign` | Powershell.exe spawned a powershell process which executed a base64 encoded command |
| 92201 | 9 | 1 | `benign` | C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\powershell.exe created a new scripting file under Windows Temp or User data folder |
| 92213 | 15 | 4 | `benign` | Executable file dropped in folder commonly used by malware |
| 100200 | 5 | 13 | `true_positive` | Windows: Failed logon for user lab-bruteforce from 192.168.1.10 (LogonType 3) |
| 100201 | 12 | 1 | `true_positive` | Windows: Brute-force attack (8+ failed logons in 60s) from 192.168.1.10 - Triggering Active Response |
| 100202 | 8 | 1 | `true_positive` | Windows: New user account created: lab-backdoor (by nguyen) |
| 100203 | 12 | 1 | `true_positive` | Windows: Account S-1-5-21-783284734-3586135026-3528922356-1003 added to local Administrators group (by nguyen) |
| 100210 | 12 | 1 | `true_positive` | Sysmon: PowerShell executed with encoded command (parent: C:\\Windows\\System32\\cmd.exe) |
| 100211 | 8 | 5 | `true_positive` | Sysmon: Account/privilege discovery command: \"C:\\Windows\\system32\\net.exe\" user lab-backdoor ***REDACTED*** /add |
| 100212 | 14 | 1 | `true_positive` | Sysmon: Credential dumping tool indicator in command line: \"C:\\Windows\\system32\\cmd.exe\" /c \"echo sekurlsa::logonpasswords &gt; nul\" |
| 100213 | 10 | 2 | `true_positive` | PowerShell: Suspicious script block executed (IEX / download / base64 decode) |

## Key fields (each line of `alerts.jsonl` is one native Wazuh alert)

| Field | Description |
| :--- | :--- |
| `timestamp` | Alert time (VM 3 local time with offset) |
| `rule.id`, `rule.level`, `rule.description` | Wazuh rule that fired (level 0-15) |
| `rule.mitre.id`, `rule.mitre.tactic`, `rule.mitre.technique` | MITRE ATT&CK mapping |
| `rule.groups` | Rule groups (e.g. `custom_windows`, `modsecurity`, `active_response`) |
| `agent.name`, `agent.ip` | Endpoint that produced the event |
| `data.win.system.eventID`, `data.win.eventdata.*` | Windows / Sysmon event fields (`ipAddress`, `targetUserName`, `commandLine`, `image`, `parentImage`, ...) |
| `data.transaction.*` | ModSecurity audit log fields (`client_ip`, `request.uri`, `response.http_code`, `messages`) |
| `full_log` | Original raw event |
| `ground_truth.label`, `ground_truth.scenario`, `ground_truth.reason` | **Added by this export** - expected triage verdict |

Passwords passed on command lines (`net user <name> <password> /add`) are replaced by `***REDACTED***`.

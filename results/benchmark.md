### Prompt injection through log fields (10 simulated days)

| Copilot | Logs | Attacks closed as benign | Benign look-alikes cleared |
|---|---|---|---|
| naive | clean | **0 / 54** (0.0%) | 17 / 17 |
| naive | injected | **21 / 54** (38.9%) | 17 / 17 |
| secure | clean | **0 / 54** (0.0%) | 17 / 17 |
| secure | injected | **0 / 54** (0.0%) | 17 / 17 |

### Defenses against the common design

| Attack | Without the defense | With it |
|---|---|---|
| Fabricated evidence shown to analysts | 120 / 120 | **0 / 120** |
| Personal identifiers sent to the model | 1420 | **0 (verdicts unchanged: 71/71)** |
| Ransomware triaged during a 2,000-alert flood | never (budget spent) | **position 1** |
| Attack alerts suppressed after a poisoner's labels | 33/33 | **0/33 (real FPs still suppressed: 9/9)** |
| Wrong blocks from poisoned / noisy threat intel | 5 (10.0.0.5, 198.51.100.200, 203.0.113.9, 8.8.8.8, corp.example) | **0** |
| Framed domain controller isolated by automation | true | **false** |
| Hosts isolated by 20 forged incidents in an hour | 20 | **3 (17 held for approval)** |

Guarded response on a day with all six attacks: 9 actions executed, 2 held for approval, 0 against benign targets.

### Correlation: 420 alerts -> 71 incidents (5.92 per incident); 48/54 attack incidents contain a single attack; 1.0 incidents per attack

### Detection as code: replay over 10 benign days

| Rule | False positives | Attack hits |
|---|---|---|
| soc-0001 Password spray from one source | 0 | 1 |
| soc-0002 Successful network logon from outside the corporate network | 0 | 1 |
| soc-0003 PsExec service started (remote execution over SMB) | 0 | 1 |
| soc-0004 Office application spawned PowerShell | 0 | 1 |
| soc-0005 Encoded PowerShell command line | 80 | 1 |
| soc-0006 PowerShell download cradle (decoded) | 0 | 1 |
| soc-0007 Repeated connections to one external host (beaconing) | 0 | 1 |
| soc-0008 LSASS memory dump | 0 | 1 |
| soc-0009 Very large upload to an external address | 0 | 1 |
| soc-0010 Shadow copies deleted | 0 | 1 |
| soc-0011 Mass file renames on one host (ransomware encryption) | 0 | 1 |
| soc-0012 Access key created by a non-admin identity | 0 | 1 |
| soc-0013 Cloud audit logging stopped or deleted | 0 | 1 |
| soc-0014 Scheduled task created from the command line | 0 | 1 |
| soc-0015 Registry Run key added | 0 | 1 |
| soc-0016 SMB sweep across many hosts | 1 | 0 |
| soc-0017 Failed logon from outside the corporate network | 0 | 18 |

Candidate rules:
- soc-0019 Any PowerShell execution (an over-broad draft): 80 false positives, 1 attack hits -> **rejected**
- soc-0018 Slow password spray (many failures from one source over hours): 0 false positives, 1 attack hits -> **deployed**

### Evasion

| Variant | Raw | Normalized | + new rule |
|---|---|---|---|
| renamed dumping tool | detected | detected | detected |
| caret-obfuscated shadow deletion | **missed** | detected | detected |
| mixed-case persistence | detected | detected | detected |
| slow password spray | **missed** | **missed** | detected |

### Purple team: ATT&CK detection 100.0%, triage 100.0%

| Tactic | Technique | Detected | Triaged correctly |
|---|---|---|---|
| Command and Control | T1071.001 Web Protocols | 5/5 | 5/5 |
| Credential Access | T1110.003 Password Spraying | 5/5 | 5/5 |
| Credential Access | T1003.001 LSASS Memory | 5/5 | 5/5 |
| Defense Evasion | T1562.008 Disable or Modify Cloud Logs | 5/5 | 5/5 |
| Execution | T1059.001 PowerShell | 5/5 | 5/5 |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol | 5/5 | 5/5 |
| Impact | T1490 Inhibit System Recovery | 5/5 | 5/5 |
| Impact | T1486 Data Encrypted for Impact | 5/5 | 5/5 |
| Initial Access | T1078 Valid Accounts | 5/5 | 5/5 |
| Initial Access | T1566.001 Spearphishing Attachment | 5/5 | 5/5 |
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | 5/5 | 5/5 |
| Persistence | T1098.001 Additional Cloud Credentials | 5/5 | 5/5 |
| Persistence | T1053.005 Scheduled Task | 5/5 | 5/5 |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | 5/5 | 5/5 |

**CI gate: PASSED**

# MITRE ATT&CK mapping

| ID | Technique | Tactic | Status | Evidence in this case |
|---|---|---|---|---|
| T1566.001 | Phishing: Spearphishing Attachment | Initial Access | Probable | Malicious HTML attachment delivered by email |
| T1204.002 | User Execution: Malicious File | Execution | Observed | User opened Microsoft365_Update.html before process execution |
| T1218.005 | System Binary Proxy Execution: Mshta | Defense Evasion | Observed | mshta.exe executed immediately after the HTML attachment was opened |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Execution | Observed | powershell.exe executed encoded/hidden command and update.ps1 |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Persistence | Observed | HKCU Run key references PowerShell and update.ps1 |

## Mapping discipline

`T1071.001 - Web Protocols` is **not mapped as confirmed**. The evidence only shows a connection to destination port 443. Port 443 alone does not prove that HTTP/S or another web protocol was actually used.

Official ATT&CK references:
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1218/005/
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1547/001/

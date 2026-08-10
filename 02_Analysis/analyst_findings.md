# Analyst findings

## Verdict
Confirmed malicious phishing incident with suspicious code execution and strong evidence of endpoint compromise/persistence activity.

## Severity
**High.** The evidence shows user interaction, suspicious process execution, outbound communication, script creation/execution and a persistence mechanism. The case is not rated Critical because the supplied evidence does not establish lateral movement, privileged/domain compromise, data exfiltration, ransomware, multiple affected hosts, or impact to a critical business service.

## Confirmed scope
- 1 user is confirmed to have interacted with the email.
- 1 endpoint is confirmed to have executed the observed process chain.
- No additional affected host is confirmed by the supplied evidence.

## Key process chain
```text
Microsoft365_Update.html
  -> mshta.exe
     -> powershell.exe -NoP -W Hidden -EncodedCommand ...
        -> outbound connection to 45.148.10[.]25:443
        -> creates C:\Users\Public\update.ps1
        -> executes update.ps1 with ExecutionPolicy Bypass
        -> sets HKCU Run key for probable persistence
```

## Evidence gaps
- The encoded PowerShell command is truncated, so its decoded content cannot be established.
- No file hash is provided.
- No network capture confirms the application-layer protocol on port 443.
- No authentication telemetry confirms credential theft.
- No evidence confirms lateral movement or data exfiltration.

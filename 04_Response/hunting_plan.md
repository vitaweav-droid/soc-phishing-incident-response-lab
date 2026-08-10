# Hunting and scoping plan

## IOC-based searches
Search across email, DNS/proxy/firewall, EDR and endpoint telemetry for:
- `45.148.10[.]25`
- `micros0ft-security[.]com`
- `office365-authentication[.]top`
- `Microsoft365_Update.html`
- `update.ps1`
- associated sender / Return-Path / Reply-To values

## Behavior-based searches
Search for:
- `mshta.exe` spawning `powershell.exe` or `pwsh.exe`;
- PowerShell with `-EncodedCommand` and hidden-window flags;
- PowerShell executing scripts from unusual user-writable paths;
- Registry Run/RunOnce values referencing PowerShell or `.ps1`;
- suspicious outbound connections immediately following these process chains.

## Questions the hunt must answer
1. Did the same email reach other users, and did anyone interact with it?
2. Did any other endpoint contact the same destination or show the same process chain?
3. Are there additional persistence, privilege, authentication, lateral-movement or data-access indicators?

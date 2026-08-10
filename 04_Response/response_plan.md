# Containment, eradication and recovery plan

## Containment
1. Isolate the affected endpoint from normal network access, subject to the organization's evidence-preservation procedure.
2. Block the known malicious/suspicious IP, domains, URL and sender indicators at appropriate email, proxy, DNS, firewall or EDR controls.
3. Protect the affected identity if credential exposure is suspected; use the organization's identity-response process rather than resetting credentials blindly.

## Evidence preservation before destructive actions
Preserve, where available:
- original `.eml`/`.msg` and complete email headers;
- HTML attachment and cryptographic hash;
- Windows/Sysmon/PowerShell/EDR telemetry;
- process tree and command lines;
- DNS/proxy/firewall/network telemetry;
- authentication/sign-in logs;
- relevant registry values and file metadata.

## Eradication
After evidence preservation and validation:
1. Remove `C:\Users\Public\update.ps1` if confirmed malicious.
2. Remove the malicious `HKCU\...\Run` persistence value.
3. Hunt for and remove additional malicious files, scheduled tasks, services, Run/RunOnce entries or other persistence mechanisms found during the investigation.

## Recovery
Before reconnecting the endpoint:
1. Validate that identified malicious artifacts and persistence are removed.
2. Confirm no suspicious processes or network connections remain.
3. Reset/revoke credentials and sessions when evidence or policy requires it.
4. Reconnect under enhanced monitoring and watch for recurrence.

## Closure criteria
Do not mark the incident Closed until scope is understood, eradication is validated, recovery is completed, monitoring shows no recurrence for the defined observation period, and documentation/lessons learned are complete.

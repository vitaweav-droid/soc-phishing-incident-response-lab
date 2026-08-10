# Detection Engineering Notes

The Sigma rules in this directory are experimental detections derived from the controlled simulation.

## Design choices

- `mshta.exe → powershell.exe` is treated as a high-signal process relationship, but an alert still requires analyst validation.
- The encoded/hidden PowerShell rule requires both encoded-command and hidden-window indicators.
- Registry persistence detection focuses on Run/RunOnce values that reference PowerShell or `.ps1`.
- IOC blocking is a response action; it is not the same as behavior-based detection.

## Production caution

Before deployment, each rule requires:

1. Mapping to the target SIEM/EDR schema.
2. Validation against real telemetry.
3. False-positive analysis and tuning.
4. Severity/priority alignment with the organization's detection policy.

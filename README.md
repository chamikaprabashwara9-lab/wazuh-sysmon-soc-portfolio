# Windows 11 + Sysmon + Wazuh SOC Detection & Incident Response Lab

End-to-end SOC portfolio lab validating host telemetry ingestion, alert triage, forensic artifact inspection, false-positive tuning awareness, and MITRE ATT&CK detection coverage gaps.

## Full Report
- **Portfolio Deliverable:** `Wazuh Sysmon SOC Portfolio Report.pdf` (full walkthroughs, forensic captures, tuning notes, and recommendations)

## Lab Architecture
- **Endpoint:** Windows 11 (`DESKTOP-3IS4127`, Wazuh Agent `001`, `192.168.161.154`)
- **SIEM Server:** Wazuh Server (`wazhu-server`, `192.168.161.156`)
- **Telemetry Stack:** Sysmon v15.31 (SwiftOnSecurity baseline), Windows EventChannel, Microsoft Defender, Wazuh Dashboard (`wazuh-alerts-4.x-2026.12.28`)

## Incident Detection & Validation Matrix

| ID | Scenario / Activity | MITRE ATT&CK | Primary Evidence & Rules | Status |
| :--- | :--- | :--- | :--- | :--- |
| `IR-001` / `IR-002` | Service persistence triage & cleanup | `T1543.003` | Windows service baseline verification and remediation | Completed |
| `IR-003` | Sysmon to Wazuh pipeline integration | — | Agent `001` (`192.168.161.154` to `192.168.161.156`), Sysmon EID 1/11 | Verified |
| `IR-004` | Encoded PowerShell & discovery chain | `T1059.001` | Rules `92057` (L12), `92205` (L9), `92031`, `92039` (`net.exe`) | Verified |
| `IR-005` | EICAR test drop & file-drop alert | `T1105` | Defender `ThreatID 2147519003` + Rule `92213` (L15, EID 11) | Verified |
| `IR-006` | Scheduled Task persistence & cleanup | `T1053.005` | `schtasks` create/delete (`SocLabPersistenceTest`); no Wazuh rule hit | Gap Noted |

## Key Findings & Tuning Notes
- **Telemetry Growth:** Indexed events for Agent `001` increased from 493 hits to 561 hits across the validation window, including bursts of Rule `92217` (Level 6).
- **High-Severity Triage (`Rule 92213`):** Correlated Sysmon Event ID 11 (`FileCreate`) metadata for `powershell.exe` (`PID 3696`) referencing `C:\Users\chami\AppData\Local\Temp\__PSScriptPolicyTest_aetgpnj0.h5v.ps1`, highlighting the need for scoped exclusions rather than disabling high-severity rules.
- **Coverage Gap (`T1053.005`):** Local `schtasks` creation and deletion succeeded without triggering a matching Wazuh alert, pointing to custom correlation rule opportunities.[cite: 2, 3, 4, 7, 8, 9]

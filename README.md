# Testing Microsoft Defender ASR rules with Intune

Could I stop a copied Windows utility from running while keeping the original available on the same Windows 11 VM?

**Yes.** In Audit mode, the copy of `whoami.exe` ran and Defender logged event **1122**. In Block mode, the original still ran from System32, while the copy returned **Access is denied**. Defender recorded event **1121** for the copied file. After I removed the policy assignment and synced the VM, the copy ran again.

![PowerShell control test showing the original returning the lab account and the copied executable being denied](screenshots/09-asr-control-test.png)

## 1. Establish a baseline

I used one Intune-managed Windows VM and a dedicated test account. I checked Defender and the configured Attack Surface Reduction (ASR) rules in Windows PowerShell before changing the policy.

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled,
    RealTimeProtectionEnabled, BehaviorMonitorEnabled, IsTamperProtected,
    AntivirusSignatureLastUpdated

Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids,
    AttackSurfaceReductionRules_Actions
```

Defender reported `Normal` mode. Antivirus, real-time protection and behavior monitoring were enabled. Tamper protection was off. The two ASR fields were empty, which gave me a reference point for rollback.

[View the Defender baseline](screenshots/01-defender-baseline.png)

## 2. Deploy one rule in Audit mode

In **Intune → Endpoint security → Attack surface reduction**, I created a Windows policy and scoped it to the test group. I wanted to see what the rule would flag before enforcing it.

| Setting | Lab value |
| --- | --- |
| Policy | ASR - Attack Surface Reduction - IT Test |
| Profile | Attack Surface Reduction Rules |
| Included group | `SG-Devices-Ring0-IT-Test` |
| Rule | Block use of copied or impersonated system tools |
| Rule ID | `c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb` |
| Initial action | Audit (2) |

After the [Intune policy review](screenshots/02-asr-audit-policy.png) and device sync, I repeated the preference query. The VM reported the expected rule ID with action `2`.

![Defender reporting the lab rule and action 2](screenshots/03-asr-audit-verification.png)

## 3. Run the copied executable

I chose `whoami.exe` because it prints the current account, giving me an easy way to tell whether it ran. I used a dedicated folder on the lab VM.

```powershell
New-Item -ItemType Directory -Path C:\ASR-Test -Force
Copy-Item C:\Windows\System32\whoami.exe C:\ASR-Test\
C:\ASR-Test\whoami.exe
```

The [copy printed the lab account](screenshots/04-audit-execution.png). To check whether Defender had detected the launch, I queried its Operational log.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Windows Defender/Operational'
    Id = 1122
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

![Audit event 1122 identifying the rule, copied file and PowerShell process](screenshots/05-asr-audit-event.png)

## 4. Enforce the rule and repeat the test

I changed [the same rule to Block](screenshots/06-asr-block-policy.png), kept the assignment in place and synced the VM. Copying the file still worked. When I launched it, [PowerShell reported access denied and Windows Security displayed a notification](screenshots/07-asr-block-execution.png).

An access error alone could have several causes. I repeated the event query with `Id = 1121` and matched the rule ID and file path against the earlier audit event.

| Evidence from the VM | Audit | Block |
| --- | --- | --- |
| Local time, 23 Dec 2026 | 00:03:30 | 00:12:13 |
| Defender event ID | 1122 | 1121 |
| Target | `C:\ASR-Test\whoami.exe` | `C:\ASR-Test\whoami.exe` |
| Initiating process | `powershell.exe` | `powershell.exe` |
| Outcome | Account printed | Execution denied |

![Block event 1121 showing the same ASR rule ID and target path](screenshots/08-asr-block-event.png)

## 5. Compare the original and the copy

With Block still active, I ran both commands from the same PowerShell session.

```powershell
C:\Windows\System32\whoami.exe
C:\ASR-Test\whoami.exe
```

The [control test](screenshots/09-asr-control-test.png) showed that the original still worked. The copy failed. This narrowed the finding to the copied executable in this test. Other tools and locations would need their own tests.

## 6. Roll back and verify

I [removed the test group from the policy](screenshots/10-asr-rollback.png) and kept the policy in Intune. After sync, I checked the ASR preferences and ran the copy again. The rule was no longer listed, and the copy returned the lab account. Both checks matched the expected rollback outcome.

![Empty ASR preference fields and successful execution after rollback](screenshots/11-asr-rollback-verification.png)

## PowerShell helpers

These read-only scripts adapt the commands above for repeat checks. Run them from the repository root in an elevated Windows PowerShell session on the lab VM.

```powershell
.\scripts\Get-AsrStatus.ps1
.\scripts\Get-AsrEvents.ps1 -Since (Get-Date).AddHours(-2)
```

- [Get-AsrStatus.ps1](scripts/Get-AsrStatus.ps1) looks up the rule ID and reads the action at the same array index. It distinguishes a missing rule from an explicitly disabled rule.
- [Get-AsrEvents.ps1](scripts/Get-AsrEvents.ps1) checks the last 24 hours by default. It looks for the exact rule ID and path in the event data. Adjust `-Since` for older tests. If no matches appear, inspect the raw log using the query in section 3 with `Id = 1121, 1122`.

The screenshots show the original interactive commands. Both PowerShell scripts were successfully tested on the
Windows 11 lab VM after rollback.

- [ASR event analysis results](screenshots/12-asr-events-script.png)
- [Defender and ASR status results](screenshots/13-asr-status-script.png)

## Microsoft Learn

- [ASR rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [Configure ASR rules and exclusions](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure)

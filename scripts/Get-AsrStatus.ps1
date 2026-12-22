# Read the VM's Defender status and the action for the rule used in this lab.
$ruleId = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'
$status = Get-MpComputerStatus -ErrorAction Stop
$preferences = Get-MpPreference -ErrorAction Stop
$ids = $preferences.AttackSurfaceReductionRules_Ids
$actions = $preferences.AttackSurfaceReductionRules_Actions
$mode = 'Rule not listed'
for ($i = 0; $i -lt $ids.Count; $i++) {
    if ([string]$ids[$i] -eq $ruleId) {
        if ($i -ge $actions.Count) { throw 'Missing action for the matching ASR rule.' }
        $mode = switch ([int]$actions[$i]) {
            0 { 'Disabled (0)' }
            1 { 'Block (1)' }
            2 { 'Audit (2)' }
            6 { 'Warn (6)' }
            default { "Unknown action ($_)" }
        }
        break
    }
}
[pscustomobject]@{
    AMRunningMode = $status.AMRunningMode
    AntivirusEnabled = $status.AntivirusEnabled
    RealTimeProtectionEnabled = $status.RealTimeProtectionEnabled
    BehaviorMonitorEnabled = $status.BehaviorMonitorEnabled
    IsTamperProtected = $status.IsTamperProtected
    AntivirusSignatureLastUpdated = $status.AntivirusSignatureLastUpdated
    RuleId = $ruleId
    RuleMode = $mode
}

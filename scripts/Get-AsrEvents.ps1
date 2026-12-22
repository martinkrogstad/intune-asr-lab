# Find Defender audit and block events for this rule and the exact lab path.
param(
    [datetime]$Since = (Get-Date).AddDays(-1)
)

$ruleId = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'
$testPath = 'C:\ASR-Test\whoami.exe'
$filter = @{
    LogName = 'Microsoft-Windows-Windows Defender/Operational'
    Id = 1121, 1122
    StartTime = $Since
}
try {
    $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
} catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        Write-Warning 'No ASR audit or block events in this time window.'
        return
    }
    throw
}

$found = $false
foreach ($event in $events) {
    $values = @($event.Properties | ForEach-Object { [string]$_.Value })
    if (($values -contains $ruleId) -and ($values -contains $testPath)) {
        $found = $true
        [pscustomobject]@{
            TimeCreated = $event.TimeCreated
            EventId = $event.Id
            Mode = if ($event.Id -eq 1122) { 'Audit' } else { 'Block' }
            Path = $testPath
            RecordId = $event.RecordId
        }
    }
}
if (-not $found) {
    Write-Warning 'No exact rule and path match. Check the time range and raw event fields.'
}

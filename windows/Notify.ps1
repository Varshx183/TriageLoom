#Requires -Version 5.1
param([switch]$History,[switch]$Test,[switch]$Once)
$ErrorActionPreference = 'Stop'
$appId = 'TriageLoom.Desktop'
$root = Join-Path $env:LOCALAPPDATA 'TriageLoom'
$state = Join-Path $root 'notification-cursor.txt'
$status = Join-Path $root 'listener-status.json'
$envFile = Join-Path (Split-Path $PSScriptRoot) '.env'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]
[void][Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime]
if ($History) {
    [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($appId) |
        ForEach-Object { $_.Content.GetXml() }
    return
}
[void][System.IO.Directory]::CreateDirectory($root)
$notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId)
function Send-TriageLoomToast([string]$Heading,[string]$Message,[string]$Id) {
    if ($null -ne $notifier.Setting -and [int]$notifier.Setting -ne 0) { throw 'Notifications disabled' }
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text></text><text></text></binding></visual></toast>')
    $nodes = $xml.GetElementsByTagName('text')
    $nodes.Item(0).InnerText = $Heading
    $nodes.Item(1).InnerText = $Message
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $toast.Tag = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Id))).Replace('-','').Substring(0,16)
    } finally { $hash.Dispose() }
    $notifier.Show($toast)
}
if ($Test) {
    Send-TriageLoomToast 'TriageLoom notification test' 'Windows delivery check. No new incident.' 'test'
    return
}
Add-Type -AssemblyName System.Net.Http
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [System.Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(8)
function Read-TriageLoomNotices([int]$Page) {
    $response = $client.GetAsync("http://127.0.0.1:8000/list/notification?page=$Page").GetAwaiter().GetResult()
    try {
        [void]$response.EnsureSuccessStatusCode()
        $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
    } finally { $response.Dispose() }
}
function Save-TriageLoomCursor([string]$Id) {
    [IO.File]::WriteAllText("$state.new",$Id)
    if ([IO.File]::Exists($state)) { [IO.File]::Replace("$state.new",$state,"$state.bak") }
    else { [IO.File]::Move("$state.new",$state) }
}
function Update-TriageLoomInbox {
    $line = [IO.File]::ReadLines($envFile) | Where-Object { $_ -match '^VIEW_KEY=' } | Select-Object -First 1
    if (!$line) { throw 'View key missing' }
    $client.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$line.Substring(9).Trim())
    $batch = Read-TriageLoomNotices 1
    if (![IO.File]::Exists($state)) {
        $first = $batch.items | Select-Object -First 1
        Save-TriageLoomCursor ([string]$first.id)
        return
    }
    $previous = [IO.File]::ReadAllText($state)
    $fresh = [Collections.Generic.List[object]]::new()
    $seen = @{}
    :pages for ($page=1; $page -le 20; $page++) {
        if ($page -gt 1) { $batch = Read-TriageLoomNotices $page }
        foreach ($item in $batch.items) {
            if ($item.id -eq $previous) { break pages }
            if (!$seen.ContainsKey($item.id)) { $fresh.Add($item); $seen[$item.id]=$true }
        }
        if ($page*10 -ge $batch.total) { break }
    }
    if (!$fresh.Count) { return }
    $latest = $fresh[0]
    $heading = "$($latest.severity) - $($latest.title)"
    $body = "$($latest.asset) - $($latest.label)"
    if ($fresh.Count -gt 1) {
        $heading = "$($fresh.Count) TriageLoom updates"
        $body = "Latest: $($latest.severity) - $body"
    }
    Send-TriageLoomToast $heading $body $latest.id
    Save-TriageLoomCursor $latest.id
    $script:lastSent = [DateTime]::UtcNow.ToString('o')
}
$lastSent = $null
if (Test-Path -LiteralPath $status) {
    try { $lastSent = (Get-Content -LiteralPath $status -Raw | ConvertFrom-Json).lastSubmitted }
    catch { $lastSent = $null }
}
$previousHealth = ''
do {
    $health = 'Listening'
    try { Update-TriageLoomInbox }
    catch {
        $health = if ($_.Exception.Message -eq 'Notifications disabled') { 'Windows notifications disabled' } else { 'Retrying: ' + $_.Exception.GetType().Name }
        if ($Once) { throw }
    }
    if ($previousHealth -ne $health -or $lastReported -ne $lastSent) {
        @{state=$health;changed=[DateTime]::UtcNow.ToString('o');lastSubmitted=$lastSent} |
            ConvertTo-Json | Set-Content -LiteralPath $status -Encoding UTF8
        $previousHealth=$health
        $lastReported=$lastSent
    }
    if (!$Once) { Start-Sleep -Seconds 5 }
} while (!$Once)

# The Windows installer on a real system (CI runner): silent per-user install,
# the service through Task Scheduler and the windowless launcher, registry
# entries for qalaa:// and notifications, upgrade, uninstall (data kept).
# Run from apps/desktop after `package-native.mjs nsis`.
$ErrorActionPreference = "Stop"
$setup = (Get-ChildItem release-native\Qalaa-Setup-*.exe | Select-Object -First 1).FullName
$dir = Join-Path $env:LOCALAPPDATA "Programs\Qalaa"
$data = Join-Path $env:APPDATA "Qalaa Desktop"
function Ok($m) { Write-Output "ok - $m" }
function Fail($m) {
  Write-Output "FAILED: $m"
  if (Test-Path "$data\logs\daemon.log") { Get-Content "$data\logs\daemon.log" -Tail 40 }
  exit 1
}
function WaitFor($seconds, $what, [scriptblock]$test) {
  for ($i = 0; $i -lt $seconds * 2; $i++) { if (& $test) { return }; Start-Sleep -Milliseconds 500 }
  Fail "timed out waiting for $what"
}
function Ipc($method) { node test/ipc-call.mjs $method 2>$null }
# Start-Process -Wait waits for the whole process tree, and the installer leaves the tray running:
# wait for the installer process itself.
function RunAndWait($file, $arguments) {
  $p = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
  if (-not $p.WaitForExit(300000)) { Fail "$file didn't finish in 5 minutes" }
}

# The README's and release notes' PowerShell checksum check, exactly as published, on this installer.
$sums = Join-Path (Split-Path $setup) "SHA256SUMS.txt"
$name = Split-Path $setup -Leaf
"$((Get-FileHash -Algorithm SHA256 $setup).Hash.ToLower())  $name" | Set-Content -NoNewline -Encoding ascii $sums
Push-Location (Split-Path $setup)
$file = $name
$expected = (Select-String -Path SHA256SUMS.txt -Pattern ("^([0-9a-f]{64})  " + [regex]::Escape($file) + "$")).Matches[0].Groups[1].Value
$actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
$result = if ($expected -and $actual -eq $expected) { "OK: $file" } else { "MISMATCH or not listed: $file" }
Pop-Location
if ($result -ne "OK: $name") { Fail "the documented checksum check: $result" }
Ok "the documented PowerShell checksum check works ($result)"

RunAndWait $setup "/S"
foreach ($f in "qalaa-daemon.exe", "qalaa-tray.exe", "qalaa-command.exe", "qalaa-ipc-gate.exe", "qalaa-scan.exe", "Uninstall Qalaa.exe") {
  if (-not (Test-Path (Join-Path $dir $f))) { Fail "$f installed" }
}
Ok "installed per user into $dir"

$task = schtasks /Query /TN "\Qalaa\Background service" /XML 2>$null
if (-not $task) { Fail "the logon task exists" }
if (-not ($task -match "qalaa-tray.exe") -or -not ($task -match "--run-service")) { Fail "the task runs the windowless launcher" }
Ok "logon task registered (runs qalaa-tray --run-service)"
WaitFor 60 "the service to answer" { (Ipc "home.get") -ne $null }
Ok "the packaged service (single executable behind qalaa-ipc-gate) answers over qalaa-ipc"
$status = & (Join-Path $dir "qalaa-daemon.exe") --startup status | Out-String | ConvertFrom-Json
if (-not ($status.registered -and $status.enabled -and $status.current)) { Fail "startup status: $($status | ConvertTo-Json -Compress)" }
Ok "start at login: $($status.mechanism), enabled, current"
$cmd = (Get-ItemProperty "HKCU:\Software\Classes\qalaa\shell\open\command")."(default)"
if ($cmd -ne ('"' + (Join-Path $dir "qalaa-tray.exe") + '" --open-url "%1"')) { Fail "qalaa:// command: $cmd" }
if ((Get-ItemProperty "HKCU:\Software\Classes\AppUserModelId\app.qalaa.desktop").DisplayName -ne "Qalaa") { Fail "notification identity" }
Ok "qalaa:// handler and notification identity registered"
if (-not (Get-Process qalaa-tray -ErrorAction SilentlyContinue)) { Fail "the tray runs" }
Ok "the tray runs"
$updates = Ipc "updates.get" | ConvertFrom-Json
if (-not $updates.installs) { Fail "an installed copy can install signed updates" }
Ok "updates: installs signed updates (none offered without a pinned release key: $($updates.update.state))"

# Upgrade: the installer again over the running copy.
RunAndWait $setup "/S"
WaitFor 60 "the service after the upgrade" { (Ipc "home.get") -ne $null }
$tasks = schtasks /Query /FO CSV /NH 2>$null | Select-String "Qalaa"
if (($tasks | Measure-Object).Count -ne 1) { Fail "one task after the upgrade: $tasks" }
Ok "reinstalled over the running copy: one task, the service answers again"

RunAndWait (Join-Path $dir "Uninstall Qalaa.exe") @("/S", "_?=$dir")
Start-Sleep -Seconds 2
if (schtasks /Query /TN "\Qalaa\Background service" 2>$null) { Fail "the task removed" }
if (Test-Path "HKCU:\Software\Classes\qalaa") { Fail "qalaa:// handler removed" }
if (Get-Process qalaa-daemon, qalaa-tray -ErrorAction SilentlyContinue) { Fail "Qalaa stopped" }
if (Test-Path (Join-Path $dir "qalaa-daemon.exe")) { Fail "program files removed" }
if (-not (Test-Path $data)) { Fail "the person's data stays" }
Ok "uninstalled: task, registry entries and program files gone, processes stopped, data kept"
Write-Output "All Windows package checks passed."
# The last check deliberately ran a failing schtasks query; its exit code is not the result.
exit 0

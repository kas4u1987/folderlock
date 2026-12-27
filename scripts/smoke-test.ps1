#requires -Version 5.1
<#
.SYNOPSIS
    End-to-end smoke test for folderlock.exe against an isolated index and a
    scratch workspace. Exercises full lock/unlock/hide/passwd/recover/remove
    cycles and verifies live filesystem state between steps.

.USAGE
    pwsh scripts/smoke-test.ps1                      # auto-find a built exe
    pwsh scripts/smoke-test.ps1 -ExePath <path>      # explicit exe
    pwsh scripts/smoke-test.ps1 -KeepWorkspace       # inspect the scratch dir afterwards

.NOTES
    Exits 0 when every check passes, 1 otherwise.
#>
[CmdletBinding()]
param(
    [string]$ExePath = "",
    [string]$WorkDir = "",
    [switch]$KeepWorkspace
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot

# ---------------------------------------------------------------- exe lookup
if (-not $ExePath) {
    $candidates = @(
        (Join-Path $repoRoot "src\FolderLock\bin\Release\net10.0\win-x64\publish\folderlock.exe"),
        (Join-Path $repoRoot "src\FolderLock\bin\Debug\net10.0\folderlock.exe"),
        (Join-Path $repoRoot "src\FolderLock\bin\Release\net10.0\folderlock.exe")
    )
    $ExePath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $ExePath -or -not (Test-Path $ExePath)) {
    Write-Host "FAIL: no folderlock.exe found. Build first:" -ForegroundColor Red
    Write-Host "  dotnet build src/FolderLock -c Release"
    exit 1
}
$ExePath = (Resolve-Path $ExePath).Path

# ------------------------------------------------------------- workspace setup
if (-not $WorkDir) {
    $WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("fl-smoke-" + [guid]::NewGuid().ToString("N"))
}
if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
New-Item -ItemType Directory -Path $WorkDir | Out-Null

$env:FOLDERLOCK_INDEX = Join-Path $WorkDir "index.json"
$vault   = Join-Path $WorkDir "vault"
$vault2  = Join-Path $WorkDir "vault2"
$loose   = Join-Path $WorkDir "loose.txt"

New-Item -ItemType Directory -Path $vault | Out-Null
Set-Content -Path (Join-Path $vault "secret.txt") -Value "top secret" -NoNewline
New-Item -ItemType Directory -Path (Join-Path $vault "sub") | Out-Null
Set-Content -Path (Join-Path $vault "sub\inner.txt") -Value "inner" -NoNewline
New-Item -ItemType Directory -Path $vault2 | Out-Null
Set-Content -Path (Join-Path $vault2 "a.txt") -Value "vault2" -NoNewline
Set-Content -Path $loose -Value "loose file" -NoNewline

# A real PNG for the thumbnail checks.
Add-Type -AssemblyName System.Drawing
$pngBmp = [System.Drawing.Bitmap]::new(640, 480)
$pngGfx = [System.Drawing.Graphics]::FromImage($pngBmp)
$pngGfx.Clear([System.Drawing.Color]::SteelBlue)
$pngGfx.Dispose()
$pngBmp.Save((Join-Path $vault "pic.png"), [System.Drawing.Imaging.ImageFormat]::Png)
$pngBmp.Dispose()

# ------------------------------------------------------------------- harness
$script:Pass = 0
$script:Fail = 0

function Check {
    param([string]$Name, [scriptblock]$Test)
    try {
        $result = & $Test
        if ($result -eq $true) {
            $script:Pass++
            Write-Host ("  pass  " + $Name) -ForegroundColor Green
        } else {
            $script:Fail++
            Write-Host ("  FAIL  " + $Name) -ForegroundColor Red
        }
    } catch {
        $script:Fail++
        Write-Host ("  FAIL  " + $Name + "  [" + $_.Exception.Message + "]") -ForegroundColor Red
    }
}

function Invoke-Fl {
    param([string[]]$Arguments)
    # Relax EAP locally: native stderr must not throw under Stop.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $ExePath @Arguments 2>&1
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output   = (($output | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine)
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Read-Text {
    param([string]$Path)
    [System.IO.File]::ReadAllText($Path)
}

function Read-SharedText {
    param([string]$Path)
    # The serve process keeps its redirected stdout open; read with FileShareReadWrite.
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = [System.IO.StreamReader]::new($fs)
        return $reader.ReadToEnd()
    } finally {
        $fs.Dispose()
    }
}

function Test-ReadDenied {
    param([string]$Path)
    try {
        $null = [System.IO.File]::ReadAllText($Path)
        return $false
    } catch [System.UnauthorizedAccessException] {
        return $true
    }
}

function Test-AttrHas {
    param([string]$Path, [System.IO.FileAttributes]$Flag)
    return ([System.IO.File]::GetAttributes($Path) -band $Flag) -eq $Flag
}

Write-Host "folderlock smoke test"
Write-Host ("  exe:       " + $ExePath)
Write-Host ("  workspace: " + $WorkDir)
Write-Host ""

# ------------------------------------------------------------------- version
Write-Host "[version/help]"
Check "version prints 1.x" { (Invoke-Fl @("--version")).Output -match "folderlock \d+\.\d+" }
Check "help exits 0"        { (Invoke-Fl @("--help")).ExitCode -eq 0 }

# ---------------------------------------------------------------------- lock
Write-Host "[lock]"
Check "lock vault" { (Invoke-Fl @("lock", $vault, "--password", "s3cret")).ExitCode -eq 0 }
Check "read denied inside vault"      { Test-ReadDenied (Join-Path $vault "secret.txt") }
Check "enumeration denied in vault" {
    try { $null = [System.IO.Directory]::GetFileSystemEntries($vault); $false }
    catch [System.UnauthorizedAccessException] { $true }
}
Check "attributes Hidden+System set" {
    (Test-AttrHas $vault ([System.IO.FileAttributes]::Hidden)) -and
    (Test-AttrHas $vault ([System.IO.FileAttributes]::System))
}
Check "re-lock without --force rejected" {
    $r = Invoke-Fl @("lock", $vault, "--password", "s3cret")
    ($r.ExitCode -eq 1) -and ($r.Output -match "already locked")
}
Check "status shows locked" {
    $r = Invoke-Fl @("status", $vault)
    ($r.ExitCode -eq 0) -and ($r.Output -match "Locked:\s+yes") -and ($r.Output -match "Deny ACE:\s+present")
}
Check "list shows the entry" {
    $r = Invoke-Fl @("list")
    ($r.ExitCode -eq 0) -and ($r.Output -match [regex]::Escape($vault))
}
Check "list --json parses" {
    $r = Invoke-Fl @("list", "--json")
    $json = $r.Output | ConvertFrom-Json
    ($json.entries.Count -ge 1) -and ($json.entries[0].locked -eq $true)
}

# -------------------------------------------------------------------- unlock
Write-Host "[unlock]"
Check "unlock with wrong password fails" {
    $r = Invoke-Fl @("unlock", $vault, "--password", "nope")
    ($r.ExitCode -eq 1) -and ($r.Output -match "incorrect password")
}
Check "unlock succeeds" { (Invoke-Fl @("unlock", $vault, "--password", "s3cret")).ExitCode -eq 0 }
Check "lock with wrong password rejected (password kept after unlock)" {
    $r = Invoke-Fl @("lock", $vault, "--password", "wrong")
    ($r.ExitCode -eq 1) -and ($r.Output -match "incorrect password")
}
Check "content readable after unlock" { (Read-Text (Join-Path $vault "secret.txt")) -eq "top secret" }
Check "nested content readable"       { (Read-Text (Join-Path $vault "sub\inner.txt")) -eq "inner" }
Check "enumeration restored" {
    ([System.IO.Directory]::GetFileSystemEntries($vault)).Count -eq 3   # secret.txt, sub, pic.png
}
Check "Hidden+System cleared" {
    (-not (Test-AttrHas $vault ([System.IO.FileAttributes]::Hidden))) -and
    (-not (Test-AttrHas $vault ([System.IO.FileAttributes]::System)))
}
Check "unlock again says not locked" {
    (Invoke-Fl @("unlock", $vault, "--password", "s3cret")).Output -match "not locked"
}

# --------------------------------------------------------------- hide/unhide
Write-Host "[hide/unhide]"
Check "hide sets attributes" {
    $null = Invoke-Fl @("hide", $vault)
    (Test-AttrHas $vault ([System.IO.FileAttributes]::Hidden))
}
Check "hide records the item in the index" {
    $r = Invoke-Fl @("list")
    ($r.ExitCode -eq 0) -and ($r.Output -match "HIDDEN") -and ($r.Output -match [regex]::Escape($vault))
}
Check "status reports hidden" {
    (Invoke-Fl @("status", $vault)).Output -match "Hidden:\s+yes"
}
Check "hide --recursive touches descendants" {
    $null = Invoke-Fl @("hide", $vault2, "--recursive")
    (Test-AttrHas (Join-Path $vault2 "a.txt") ([System.IO.FileAttributes]::System))
}
Check "recursive hide records only the top-level path" {
    $r = Invoke-Fl @("list", "--json")
    $json = $r.Output | ConvertFrom-Json
    $paths = @($json.entries | ForEach-Object { $_.path })
    $hasTop = $paths -contains $vault2
    $hasChild = @($paths | Where-Object { $_ -match [regex]::Escape((Join-Path $vault2 "a.txt")) }).Count -gt 0
    ($hasTop -and -not $hasChild)
}
Check "unhide --recursive clears" {
    $null = Invoke-Fl @("unhide", $vault2, "--recursive")
    (-not (Test-AttrHas (Join-Path $vault2 "a.txt") ([System.IO.FileAttributes]::Hidden)))
}
Check "unhide drops the hidden-only entry" {
    $r = Invoke-Fl @("list")
    -not ($r.Output -match [regex]::Escape($vault2))
}
Check "unhide restores vault" {
    $null = Invoke-Fl @("unhide", $vault)
    (-not (Test-AttrHas $vault ([System.IO.FileAttributes]::System)))
}
Check "unhide keeps the entry that still has a password" {
    $r = Invoke-Fl @("list")
    ($r.ExitCode -eq 0) -and ($r.Output -match [regex]::Escape($vault))
}

# -------------------------------------------------------------------- passwd
Write-Host "[passwd]"
Check "passwd set on locked item" {
    $null = Invoke-Fl @("lock", $vault, "--password", "one", "--force")
    $r = Invoke-Fl @("passwd", $vault, "--password", "two", "--old-password", "one")
    ($r.ExitCode -eq 0) -and ($r.Output -match "Password changed")
}
Check "wrong old password rejected" {
    (Invoke-Fl @("passwd", $vault, "--password", "three", "--old-password", "wrong")).ExitCode -eq 1
}
Check "unlock with changed password" {
    (Invoke-Fl @("unlock", $vault, "--password", "two")).ExitCode -eq 0
}
Check "passwd --force skips old password" {
    $null = Invoke-Fl @("lock", $vault, "--password", "four", "--force")
    $r = Invoke-Fl @("passwd", $vault, "--password", "five", "--old-password", "anything", "--force")
    ($r.ExitCode -eq 0)
}
Check "unlock with forced password" {
    (Invoke-Fl @("unlock", $vault, "--password", "five")).ExitCode -eq 0
}

# --------------------------------------------------------------- file locking
Write-Host "[file lock]"
Check "lock a single file" { (Invoke-Fl @("lock", $loose, "--password", "f1")).ExitCode -eq 0 }
Check "file read denied"    { Test-ReadDenied $loose }
Check "unlock file"         { (Invoke-Fl @("unlock", $loose, "--password", "f1")).ExitCode -eq 0 }
Check "file readable again" { (Read-Text $loose) -eq "loose file" }

# -------------------------------------------------------------------- recover
Write-Host "[recover]"
Check "lock for index-loss scenario" {
    (Invoke-Fl @("lock", $vault, "--password", "lost", "--force")).ExitCode -eq 0
}
Check "index deleted (simulated loss)" {
    Remove-Item $env:FOLDERLOCK_INDEX -Force
    $true
}
Check "recover --force restores access" {
    $r = Invoke-Fl @("recover", $vault, "--force")
    ($r.ExitCode -eq 0) -and ($r.Output -match "Recovered")
}
Check "content readable after recover" { (Read-Text (Join-Path $vault "secret.txt")) -eq "top secret" }
Check "recover again: nothing to do" {
    (Invoke-Fl @("recover", $vault, "--force")).Output -match "Nothing to recover"
}

# --------------------------------------------------------------------- remove
Write-Host "[remove]"
Check "lock then remove entry" {
    $null = Invoke-Fl @("lock", $vault, "--password", "r1")
    $r = Invoke-Fl @("remove", $vault, "--force")
    ($r.ExitCode -eq 0) -and ($r.Output -match "Removed")
}
Check "item still locked after remove" { Test-ReadDenied (Join-Path $vault "secret.txt") }
Check "recover cleans it up" {
    $null = Invoke-Fl @("recover", $vault, "--force")
    (Read-Text (Join-Path $vault "secret.txt")) -eq "top secret"
}
Check "remove unmanaged path is a no-op" {
    (Invoke-Fl @("remove", $vault, "--force")).Output -match "not managed"
}

# ------------------------------------------------------------------ everyone
Write-Host "[--everyone]"
Check "lock --everyone" { (Invoke-Fl @("lock", $vault, "--password", "e1", "--everyone")).ExitCode -eq 0 }
Check "status reports Everyone" {
    (Invoke-Fl @("status", $vault)).Output -match "Everyone"
}
Check "unlock --everyone" { (Invoke-Fl @("unlock", $vault, "--password", "e1")).ExitCode -eq 0 }

# --------------------------------------------------------------------- serve
Write-Host "[serve]"
Check "lock fresh vault for serve" {
    (Invoke-Fl @("lock", $vault, "--password", "sv1", "--force")).ExitCode -eq 0
}

function Get-FreePort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start()
    $p = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port
    $l.Stop()
    return $p
}

$servePort = Get-FreePort
$serveOut = Join-Path $WorkDir "serve.out.log"
$serveErr = Join-Path $WorkDir "serve.err.log"
$serveProc = Start-Process $ExePath -ArgumentList @("serve", "--port", $servePort, "--bind", "localhost") -PassThru -WindowStyle Hidden -RedirectStandardOutput $serveOut -RedirectStandardError $serveErr

$serveReady = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $null = Invoke-WebRequest "http://localhost:$servePort/" -UseBasicParsing -TimeoutSec 2
        $serveReady = $true
        break
    } catch { }
}

$entries = (Invoke-Fl @("list", "--json")).Output | ConvertFrom-Json
$serveId = ($entries.entries | Where-Object { $_.path -eq $vault }).id

Check "serve starts and lists the index" {
    $serveReady -and
    ((Invoke-WebRequest "http://localhost:$servePort/" -UseBasicParsing -TimeoutSec 5).Content -match [regex]::Escape($vault))
}
Check "login with wrong password rejected" {
    try {
        $null = Invoke-WebRequest "http://localhost:$servePort/f/$serveId/login" -Method POST -Body @{password="bad"} -UseBasicParsing -TimeoutSec 5
        $false
    } catch { $_.Exception.Response.StatusCode.value__ -eq 401 }
}

$flsess = $null
$null = Invoke-WebRequest "http://localhost:$servePort/f/$serveId/login" -Method POST -Body @{password="sv1"} -SessionVariable flsess -UseBasicParsing -TimeoutSec 10

Check "login opens browse and serves the file" {
    $browse = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/" -WebSession $flsess -UseBasicParsing -TimeoutSec 5
    $file = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/secret.txt" -WebSession $flsess -UseBasicParsing -TimeoutSec 5
    ($browse.StatusCode -eq 200) -and
    ($browse.Content -match "secret.txt") -and
    ($file.Content -eq "top secret")
}
Check "range request returns 206" {
    $file = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/secret.txt" -WebSession $flsess -Headers @{Range="bytes=0-3"} -UseBasicParsing -TimeoutSec 5
    ($file.StatusCode -eq 206) -and ($file.Content -eq "top ")
}
Check "thumbnail endpoint serves a JPEG" {
    $t = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/pic.png?thumb=1" -WebSession $flsess -UseBasicParsing -TimeoutSec 20
    ($t.StatusCode -eq 200) -and ($t.Headers["Content-Type"] -match "image/jpeg")
}
Check "browse page shows thumbnails" {
    $b = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/" -WebSession $flsess -UseBasicParsing -TimeoutSec 5
    $b.Content -match 'class="thumb"'
}
Check "deny stripped while session open (strip mode)" {
    $log = Read-SharedText $serveOut
    if ($log -notmatch "ACE strip") { return $true }  # backup mode: ACEs never move
    $acl = Get-Acl $vault
    @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ([uint32]$_.FileSystemRights -band 0xA9) -eq 0xA9 }).Count -eq 0
}
Check "logout re-applies the deny (strip mode)" {
    $log = Read-SharedText $serveOut
    if ($log -notmatch "ACE strip") { return $true }
    $null = Invoke-WebRequest "http://localhost:$servePort/logout" -Method POST -WebSession $flsess -UseBasicParsing -TimeoutSec 5
    $acl = Get-Acl $vault
    @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' -and ([uint32]$_.FileSystemRights -band 0xA9) -eq 0xA9 }).Count -ge 1
}
Check "master set via CLI while the server runs" {
    (Invoke-Fl @("master", "set", "--password", "m1")).ExitCode -eq 0
}
Check "master status reports set" {
    (Invoke-Fl @("master", "status")).Output -match "Master password: set"
}
$msess = $null
$null = Invoke-WebRequest "http://localhost:$servePort/f/$serveId/login" -Method POST -Body @{password="m1"} -SessionVariable msess -UseBasicParsing -TimeoutSec 10
Check "master password opens the item (live index reload)" {
    $landing = Invoke-WebRequest "http://localhost:$servePort/" -WebSession $msess -UseBasicParsing -TimeoutSec 5
    $browse = Invoke-WebRequest "http://localhost:$servePort/browse/$serveId/" -WebSession $msess -UseBasicParsing -TimeoutSec 5
    ($landing.Content -match "Master session") -and
    ($browse.StatusCode -eq 200) -and
    ($browse.Content -match "secret.txt")
}
Check "login page has the show/hide password toggle" {
    $page = Invoke-WebRequest "http://localhost:$servePort/f/$serveId" -UseBasicParsing -TimeoutSec 5
    ($page.Content -match "togglePw") -and ($page.Content -match "master password")
}
Check "server stops" {
    $serveProc | Stop-Process -Force -ErrorAction SilentlyContinue
    $serveProc.WaitForExit()
    $true
}

# ------------------------------------------------------------------- summary
Write-Host ""
Write-Host ("Results: " + $script:Pass + " passed, " + $script:Fail + " failed")

if ($KeepWorkspace) {
    Write-Host ("Workspace kept at: " + $WorkDir)
} else {
    # Normalize any leftover locked state (the serve section re-locks the vault)
    # so the scratch tree can be deleted.
    foreach ($target in @($vault, $vault2, $loose)) {
        if (Test-Path $target) { $null = Invoke-Fl @("unlock", $target, "--force") }
    }

    try {
        Remove-Item $WorkDir -Recurse -Force -ErrorAction Stop
    } catch {
        Write-Host "note: could not fully clean workspace: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

if ($script:Fail -gt 0) { exit 1 }
exit 0
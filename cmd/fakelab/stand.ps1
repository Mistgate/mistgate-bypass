# The stand of the "fake" strategy on one Windows machine with WSL2: builds fakelab, serves from WSL, runs the
# client here. It stops only what it started. Run it from anywhere:  powershell -File cmd\fakelab\stand.ps1
# -Distro picks a distribution other than the default one. tcpdump there adds the packet capture.
param([int]$Rounds = 3, [int]$N = 300, [string]$Distro = '')
$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:TEMP "fakelab-$PID"
New-Item -ItemType Directory $dir | Out-Null
$pick = @(); if ($Distro) { $pick = @('-d', $Distro) }
$failed = @()
$server = $null

function Invoke-Lab {
    Write-Host "> fakelab $args"
    & "$dir\fakelab.exe" @args
    if ($LASTEXITCODE -ne 0) { $script:failed += "$args" }
}

try {
    Push-Location (Join-Path $PSScriptRoot '..\..')
    try {
        go build -o "$dir\fakelab.exe" ./cmd/fakelab
        if ($LASTEXITCODE -ne 0) { throw 'build failed' }
        $env:GOOS = 'linux'; $env:CGO_ENABLED = '0'
        go build -o "$dir\fakelab" ./cmd/fakelab
        if ($LASTEXITCODE -ne 0) { throw 'build for Linux failed' }
    }
    finally {
        Remove-Item Env:GOOS, Env:CGO_ENABLED -ErrorAction SilentlyContinue
        Pop-Location
    }
    $ip = ((wsl @pick -e hostname -I) -split '\s+')[0]
    $here = wsl @pick -e wslpath -a ($PSScriptRoot -replace '\\', '/')
    $there = wsl @pick -e wslpath -a ($dir -replace '\\', '/')
    $server = Start-Process wsl -ArgumentList ($pick + @('-u', 'root', '-e', 'sh', "`"$here/stand.sh`"", "`"$there`"", '900')) -PassThru -NoNewWindow
    for ($i = 0; -not (Test-Path "$dir\ready"); $i++) {
        if ($i -ge 120 -or $server.HasExited) { throw 'the far side did not start' }
        Start-Sleep -Milliseconds 500
    }
    foreach ($round in 1..$Rounds) {
        Write-Host "== round $round of $Rounds"
        # For the times: the same number of flows with no decoy and no loss (on the port the capture leaves out),
        # and one flow by itself.
        Invoke-Lab -to "${ip}:4444" -spec 'rec:m' -n $N
        Invoke-Lab -to "${ip}:4443" -spec 'fake:docs.example.net,4' -n 1
        Invoke-Lab -to "${ip}:4443" -spec 'fake:docs.example.net,4' -n $N
        Invoke-Lab -to "${ip}:4443" -spec 'rec:m; fake:docs.example.net,4' -n $N
        Invoke-Lab -to "${ip}:4443" -spec 'fake:stun,4' -n $N
        Invoke-Lab -to "${ip}:4443" -spec 'fake:docs.example.net,4' -close 200
        # No loss here: the decoy gets through, and every flow has to be refused.
        Invoke-Lab -to "${ip}:4444" -spec 'fake:docs.example.net,4' -n $N -want refused
    }
}
finally {
    if ($server) {
        New-Item -ItemType File "$dir\stop" | Out-Null
        if (-not $server.WaitForExit(120000)) { $failed += 'the far side did not stop' }
        Write-Host '== far side'
        if (Test-Path "$dir\server.log") {
            # The same complaint many times is one line with its count.
            Get-Content "$dir\server.log" | ForEach-Object { $_ -replace '^\S+ \S+ ', '' } | Group-Object | Sort-Object Count -Descending |
                Select-Object -First 8 | ForEach-Object { Write-Host "$($_.Count) x $($_.Name)" }
        }
        if (Test-Path "$dir\capture.code") {
            Get-Content "$dir\capture.txt"
            if ((Get-Content "$dir\capture.code") -ne '0') { $failed += 'the capture' }
        }
        else { Write-Host 'no capture: it needs tcpdump in the distribution' }
    }
    Remove-Item -Recurse -Force $dir
}
if ($failed) { Write-Host "FAIL: $($failed -join '; ')"; exit 1 }
Write-Host 'stand passed'

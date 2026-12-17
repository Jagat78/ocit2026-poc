param(
    [switch]$Rebuild,
    [switch]$SkipReplay,
    [switch]$StopWhenDone
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$logsDir = Join-Path $root "logs"
$healthTimeoutSec = 90
$composeRunner = $null
$runId = Get-Date -Format "yyyyMMdd_HHmmss_fff"
$env:METRICS_RUN_ID = $runId
if ([string]::IsNullOrWhiteSpace($env:POC_ADMIN_TOKEN) -or $env:POC_ADMIN_TOKEN.Length -lt 32) {
    throw "Set POC_ADMIN_TOKEN to a random value of at least 32 characters before running the demo."
}
if ([string]::IsNullOrWhiteSpace($env:POC_TOKEN_SECRET) -or $env:POC_TOKEN_SECRET.Length -lt 32) {
    throw "Set POC_TOKEN_SECRET to an independent random value of at least 32 characters before running the demo."
}

function Set-ComposeRunner {
    $venvCompose = Join-Path (Split-Path -Parent $root) ".venv\Scripts\podman-compose.exe"

    if (Get-Command podman-compose -ErrorAction SilentlyContinue) {
        $script:composeRunner = "global-podman-compose"
        return
    }

    if (Test-Path $venvCompose) {
        $script:composeRunner = $venvCompose
        return
    }

    try {
        podman compose version | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $script:composeRunner = "podman-compose-plugin"
            return
        }
    }
    catch {
        # Ignore and continue to final error.
    }

    throw "No compose provider found. Install podman-compose (global or in .venv) or configure 'podman compose' provider."
}

function Invoke-Compose {
    param(
        [Parameter(Mandatory = $true)][string[]]$Args
    )

    switch ($script:composeRunner) {
        "global-podman-compose" {
            & podman-compose @Args
        }
        "podman-compose-plugin" {
            & podman compose @Args
        }
        default {
            & $script:composeRunner @Args
        }
    }
}

function Wait-Health {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [int]$TimeoutSec = 60
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $resp = Invoke-RestMethod -Method Get -Uri $Url -TimeoutSec 4
            if ($null -ne $resp.status -and $resp.status -eq "ok") {
                return $true
            }
        }
        catch {
            # Keep retrying until timeout.
        }
        Start-Sleep -Milliseconds 1200
    }

    throw "Timed out waiting for service health: $Url"
}

function Register-Robot {
    param(
        [Parameter(Mandatory = $true)][string]$RobotId,
        [Parameter(Mandatory = $true)][hashtable]$Attributes
    )

    $body = @{
        robot_id = $RobotId
        attributes = $Attributes
    } | ConvertTo-Json -Depth 6

    Invoke-RestMethod -Method Post -Uri "http://localhost:8100/register" -ContentType "application/json" -Body $body -TimeoutSec 12
}

function Invoke-ProtocolFlow {
    param(
        [Parameter(Mandatory = $true)][string]$TargetRobot,
        [Parameter(Mandatory = $true)][hashtable]$Attributes
    )

    $body = @{
        target_robot = $TargetRobot
        attributes = $Attributes
    } | ConvertTo-Json -Depth 6

    Invoke-RestMethod -Method Post -Uri "http://localhost:8101/session-run" -ContentType "application/json" -Body $body -TimeoutSec 20
}

function New-AccessToken {
    param(
        [Parameter(Mandatory = $true)][string]$RobotId,
        [Parameter(Mandatory = $true)][string]$ObjectId,
        [Parameter(Mandatory = $true)][ValidateSet("writer", "reader")][string]$Role
    )

    $body = @{
        robot_id = $RobotId
        object_id = $ObjectId
        role = $Role
    } | ConvertTo-Json

    Invoke-RestMethod -Method Post -Uri "http://localhost:8100/tokens" `
        -Headers @{ "X-Admin-Token" = $env:POC_ADMIN_TOKEN } `
        -ContentType "application/json" -Body $body -TimeoutSec 12
}

function Invoke-Store {
    param(
        [Parameter(Mandatory = $true)][string]$ObjectId,
        [Parameter(Mandatory = $true)][string]$Token
    )

    $body = @{
        object_id = $ObjectId
        recipient_id = "R_B"
        version = 1
        payload = "Demo robot map and operational log; run $runId."
        token = $Token
        nonce = [guid]::NewGuid().ToString("N")
    } | ConvertTo-Json -Depth 6

    Invoke-RestMethod -Method Post -Uri "http://localhost:8101/store" `
        -ContentType "application/json" -Body $body -TimeoutSec 20
}

function Invoke-Retrieve {
    param(
        [Parameter(Mandatory = $true)][string]$ObjectId,
        [Parameter(Mandatory = $true)][string]$Token
    )

    $body = @{
        object_id = $ObjectId
        expected_version = 1
        token = $Token
        nonce = [guid]::NewGuid().ToString("N")
    } | ConvertTo-Json -Depth 6

    Invoke-RestMethod -Method Post -Uri "http://localhost:8102/retrieve" `
        -ContentType "application/json" -Body $body -TimeoutSec 20
}

function Show-MetricsSummary {
    & python (Join-Path $PSScriptRoot "summarize_metrics.py") `
        --log-dir $logsDir --run-id $runId
    if ($LASTEXITCODE -ne 0) {
        throw "Metrics summarization failed with exit code $LASTEXITCODE."
    }
}

Push-Location $root
try {
    if (-not (Test-Path $logsDir)) {
        New-Item -ItemType Directory -Path $logsDir | Out-Null
    }

    Write-Host "Checking Podman machine..."
    podman info --format '{{.Host.Arch}}' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        podman machine start | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not start the Podman machine."
        }
    }

    Set-ComposeRunner
    Write-Host "Using compose runner: $composeRunner"

    if ($Rebuild) {
        Write-Host "Bringing stack up with rebuild..."
        Invoke-Compose -Args @("up", "--build", "-d")
    }
    else {
        Write-Host "Bringing stack up..."
        Invoke-Compose -Args @("up", "-d")
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Could not start the POC services (compose exit code $LASTEXITCODE)."
    }

    Write-Host "Waiting for services to become healthy..."
    Wait-Health -Url "http://localhost:8100/health" -TimeoutSec $healthTimeoutSec | Out-Null
    Wait-Health -Url "http://localhost:8101/health" -TimeoutSec $healthTimeoutSec | Out-Null
    Wait-Health -Url "http://localhost:8102/health" -TimeoutSec $healthTimeoutSec | Out-Null

    Write-Host "Registering robots..."
    $regA = Register-Robot -RobotId "R_A" -Attributes @{ joint = "A1"; sensor = "S1"; profile = "industrial" }
    $regB = Register-Robot -RobotId "R_B" -Attributes @{ joint = "B1"; sensor = "S2"; profile = "industrial" }

    Write-Host "Running one baseline session..."
    $session =     Invoke-ProtocolFlow -TargetRobot "R_B" -Attributes @{ joint = "A1"; sensor = "S1"; profile = "industrial" }

    $regA | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $logsDir "last_register_A_$runId.json") -Encoding UTF8
    $regB | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $logsDir "last_register_B_$runId.json") -Encoding UTF8
    $session | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $logsDir "last_session_$runId.json") -Encoding UTF8

    Write-Host "Baseline session result:"
    $session | ConvertTo-Json -Depth 8

    Write-Host "Issuing object-scoped writer and reader tokens..."
    $objectId = "demo-map-1"
    $writer = New-AccessToken -RobotId "R_A" -ObjectId $objectId -Role "writer"
    $reader = New-AccessToken -RobotId "R_B" -ObjectId $objectId -Role "reader"

    Write-Host "Encrypting and uploading the payload..."
    $stored = Invoke-Store -ObjectId $objectId -Token $writer.token
    $stored | ConvertTo-Json -Depth 6

    Write-Host "Retrieving and decrypting at Robot B..."
    $retrieved = Invoke-Retrieve -ObjectId $objectId -Token $reader.token
    $retrieved | ConvertTo-Json -Depth 6

    if (-not $SkipReplay) {
        Write-Host "Running replay test from attacker script..."
        podman exec secureiort_poc_robot_a python attacker/replay_attack.py
        if ($LASTEXITCODE -ne 0) {
            throw "Replay rejection test failed with exit code $LASTEXITCODE."
        }
    }

    Show-MetricsSummary

    Write-Host "`nDemo completed. Logs and JSON outputs are in: $logsDir"

    if ($StopWhenDone) {
        Write-Host "Stopping stack (--StopWhenDone requested)..."
        Invoke-Compose -Args @("down")
    }
}
finally {
    Pop-Location
}

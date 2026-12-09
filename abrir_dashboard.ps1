param(
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"

& $env:ComSpec /c "docker info >NUL 2>&1"
if ($LASTEXITCODE -ne 0) {
    throw "Docker nao esta iniciado. Abra o Docker Desktop e tente novamente."
}

$composeFile = Join-Path $PSScriptRoot "compose.yml"
docker compose -f $composeFile up -d
if ($LASTEXITCODE -ne 0) {
    throw "Nao foi possivel iniciar os containers InfluxDB e Grafana."
}

function Wait-ForHttpStatus {
    param(
        [string]$Uri,
        [int]$ExpectedStatus
    )

    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            $response = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 3
            if ([int]$response.StatusCode -eq $ExpectedStatus) {
                return
            }
        }
        catch {
            if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq $ExpectedStatus) {
                return
            }
        }

        Start-Sleep -Seconds 2
    }

    throw "Servico nao respondeu com HTTP ${ExpectedStatus}: $Uri"
}

Wait-ForHttpStatus -Uri "http://127.0.0.1:8086/ping" -ExpectedStatus 204
Wait-ForHttpStatus -Uri "http://127.0.0.1:3000/api/health" -ExpectedStatus 200

$dashboardUrl = "http://127.0.0.1:3000/d/vibradata-secops-gemini/painel-secops-offensive-ai-gemini"
if (-not $NoOpen) {
    Start-Process $dashboardUrl
    Write-Host "Dashboard aberto: $dashboardUrl"
}

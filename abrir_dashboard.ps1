param(
    [switch]$NoOpen
)

$ErrorActionPreference = "Stop"

$containers = @(
    "offensive-ai-influxdb",
    "offensive-ai-grafana"
)

& $env:ComSpec /c "docker info >NUL 2>&1"
if ($LASTEXITCODE -ne 0) {
    throw "Docker nao esta iniciado. Abra o Docker Desktop e tente novamente."
}

foreach ($container in $containers) {
    $status = docker inspect --format "{{.State.Status}}" $container 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Container '$container' nao encontrado. A configuracao inicial dos servicos precisa ser feita primeiro."
    }

    if ($status -ne "running") {
        docker start $container
        if ($LASTEXITCODE -ne 0) {
            throw "Nao foi possivel iniciar o container '$container'."
        }
    }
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

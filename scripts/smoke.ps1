<#
.SYNOPSIS
  Proves the whole stack is up before you debug anything else.
.DESCRIPTION
  In a four-service stack, a failed "exploit" is usually a container that never
  started. Run this first, every time.
#>
$ErrorActionPreference = 'Continue'
$failures = 0

# Use 127.0.0.1, not "localhost". On Windows "localhost" resolves to ::1 first,
# and Docker Desktop's IPv6 loopback proxy accepts the connection then drops it
# without a response ("underlying connection was closed"). The published ports
# are reachable over IPv4, so pin the host explicitly — otherwise this script
# reports a healthy stack as dead, which is the exact failure it exists to catch.
$BankHost = '127.0.0.1'

function Test-Endpoint {
    param([string]$Name, [string]$Url, [int]$Expected = 200)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
        if ($response.StatusCode -eq $Expected) {
            Write-Host "  OK    $Name" -ForegroundColor Green
        } else {
            Write-Host "  FAIL  $Name (got $($response.StatusCode), expected $Expected)" -ForegroundColor Red
            $script:failures++
        }
    } catch {
        Write-Host "  FAIL  $Name ($($_.Exception.Message))" -ForegroundColor Red
        $script:failures++
    }
}

Write-Host "Smoke test:"
Test-Endpoint -Name "Keycloak realm"  -Url "http://${BankHost}:8080/realms/bank/.well-known/openid-configuration"
Test-Endpoint -Name "Backend health"  -Url "http://${BankHost}:8081/actuator/health"
Test-Endpoint -Name "Frontend"        -Url "http://${BankHost}:4200"

Write-Host "  ..    PostgreSQL"
docker compose exec -T postgres pg_isready -U bank -d bankdb | Out-Null
if ($LASTEXITCODE -eq 0) {
    Write-Host "  OK    PostgreSQL" -ForegroundColor Green
} else {
    Write-Host "  FAIL  PostgreSQL" -ForegroundColor Red
    $failures++
}

Write-Host "  ..    alice can obtain a token"
try {
    $body = @{ client_id = 'bank-frontend'; grant_type = 'password'; username = 'alice'; password = 'password' }
    $token = (Invoke-RestMethod -Method Post `
        -Uri "http://${BankHost}:8080/realms/bank/protocol/openid-connect/token" `
        -Body $body -TimeoutSec 5).access_token
    $accounts = Invoke-RestMethod "http://${BankHost}:8081/api/accounts" -Headers @{ Authorization = "Bearer $token" }
    if ($accounts.Count -ge 1) {
        Write-Host "  OK    alice sees $($accounts.Count) account(s)" -ForegroundColor Green
    } else {
        Write-Host "  FAIL  alice sees no accounts" -ForegroundColor Red
        $failures++
    }
} catch {
    Write-Host "  FAIL  token or accounts call ($($_.Exception.Message))" -ForegroundColor Red
    $failures++
}

if ($failures -gt 0) {
    Write-Host "`n$failures check(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host "`nStack is healthy." -ForegroundColor Green

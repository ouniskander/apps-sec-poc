<#
.SYNOPSIS
  Runs Maven inside a JDK 21 container.
.DESCRIPTION
  The host JDK is Java 8, which cannot build Spring Boot 3. This wrapper runs
  Maven 3.9 on Eclipse Temurin 21 in a throwaway container, mounting the module
  as /app and reusing the host ~/.m2 cache so dependencies download only once.
.EXAMPLE
  .\scripts\mvn.ps1 backend clean package
  .\scripts\mvn.ps1 security-tests test
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Module,

  [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
  [string[]]$MavenArgs
)

# NOTE: 'Continue', not 'Stop'. Maven writes progress to stderr, and Windows
# PowerShell 5.1 turns a native command's stderr into terminating error records.
# With 'Stop' that aborts the run mid-build and truncates the output; we rely on
# $LASTEXITCODE for the real result instead.
$ErrorActionPreference = 'Continue'

$modulePath = Join-Path $PSScriptRoot "..\$Module" | Resolve-Path
$m2Path = Join-Path $HOME ".m2"
if (-not (Test-Path $m2Path)) { New-Item -ItemType Directory $m2Path | Out-Null }

# host.docker.internal lets tests running in this container reach services
# published on the host by docker-compose.
docker run --rm `
  -v "${modulePath}:/app" `
  -v "${m2Path}:/root/.m2" `
  -w /app `
  -e BANK_BASE_URL=http://host.docker.internal:8081 `
  -e KEYCLOAK_BASE_URL=http://host.docker.internal:8080 `
  --add-host host.docker.internal:host-gateway `
  maven:3.9-eclipse-temurin-21 mvn @MavenArgs

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

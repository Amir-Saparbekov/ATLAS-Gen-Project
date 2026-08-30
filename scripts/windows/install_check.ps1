Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$script:OkCount = 0
$script:WarnCount = 0
$script:FailCount = 0

function Add-Check {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("OK", "WARN", "FAIL", "INFO")]
        [string]$Level,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    switch ($Level) {
        "OK" { $script:OkCount++ }
        "WARN" { $script:WarnCount++ }
        "FAIL" { $script:FailCount++ }
    }

    $color = switch ($Level) {
        "OK" { "Green" }
        "WARN" { "Yellow" }
        "FAIL" { "Red" }
        default { "Gray" }
    }
    Write-Host ("[{0}] {1}" -f $Level, $Message) -ForegroundColor $color
}

function Write-Section {
    param([Parameter(Mandatory = $true)][string]$Title)

    Write-Host ""
    Write-Host ("=== {0} ===" -f $Title) -ForegroundColor Cyan
}

function Test-Command {
    param([Parameter(Mandatory = $true)][string]$Name)

    try {
        return Get-Command -Name $Name -ErrorAction Stop
    }
    catch {
        return $null
    }
}

function Invoke-ExternalCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,

        [string[]]$Arguments = @()
    )

    try {
        $output = & $Command @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{
            ExitCode = $exitCode
            Output = (($output | Out-String).Trim())
        }
    }
    catch {
        return [pscustomobject]@{
            ExitCode = 9999
            Output = $_.Exception.Message
        }
    }
}

function Join-ProjectPath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)

    return Join-Path -Path $script:ProjectRoot -ChildPath $RelativePath
}

function Test-Port {
    param([Parameter(Mandatory = $true)][int]$Port)

    $details = @()
    $usedGetNetTcpConnection = $false

    if (Test-Command "Get-NetTCPConnection") {
        try {
            $connections = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop
            $usedGetNetTcpConnection = $true
            foreach ($connection in $connections) {
                $processName = "unknown"
                try {
                    if ($connection.OwningProcess) {
                        $process = Get-Process -Id $connection.OwningProcess -ErrorAction SilentlyContinue
                        if ($null -ne $process) {
                            $processName = $process.ProcessName
                        }
                    }
                }
                catch {
                    $processName = "unknown"
                }
                $details += ("PID {0} ({1}) on {2}:{3}" -f $connection.OwningProcess, $processName, $connection.LocalAddress, $connection.LocalPort)
            }
        }
        catch {
            $details = @()
        }
    }

    if (-not $usedGetNetTcpConnection) {
        try {
            $netstat = & netstat -ano -p tcp 2>&1
            $pattern = "^\s*TCP\s+\S+:$Port\s+\S+\s+LISTENING\s+\d+\s*$"
            $matches = @($netstat | Where-Object { $_ -match $pattern })
            foreach ($line in $matches) {
                $details += ($line.Trim())
            }
        }
        catch {
            $details = @()
        }
    }

    return [pscustomobject]@{
        Port = $Port
        Listening = ($details.Count -gt 0)
        Details = $details
    }
}

function Resolve-Executable {
    param(
        [Parameter(Mandatory = $true)][string]$CommandName,
        [string[]]$CandidatePaths = @()
    )

    $command = Test-Command $CommandName
    if ($null -ne $command) {
        if (($command.PSObject.Properties.Name -contains "Source") -and (-not [string]::IsNullOrWhiteSpace($command.Source))) {
            return $command.Source
        }
        if (($command.PSObject.Properties.Name -contains "Path") -and (-not [string]::IsNullOrWhiteSpace($command.Path))) {
            return $command.Path
        }
        return $CommandName
    }

    foreach ($candidate in $CandidatePaths) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }

    return $null
}

function Add-PythonInstallInstructions {
    Add-Check "INFO" "Official download: https://www.python.org/downloads/windows/"
    Add-Check "INFO" "Winget command: winget install -e --id Python.Python.3.12"
    Add-Check "INFO" 'If using the official installer, enable "Add Python to PATH".'
}

function Add-DockerInstallInstructions {
    Add-Check "INFO" "Official Docker Desktop Windows install: https://docs.docker.com/desktop/setup/install/windows-install/"
    Add-Check "INFO" "Winget command: winget install -e --id Docker.DockerDesktop"
    Add-Check "INFO" "Enable virtualization/WSL2 if Docker Desktop requires it."
}

function Add-OllamaInstallInstructions {
    Add-Check "INFO" "Official Ollama Windows download: https://ollama.com/download/windows"
    Add-Check "INFO" "PowerShell installer: irm https://ollama.com/install.ps1 | iex"
}

function Add-WiresharkInstallInstructions {
    Add-Check "INFO" "Official Wireshark: https://www.wireshark.org/download.html"
    Add-Check "INFO" "Npcap: https://npcap.com/"
    Add-Check "INFO" "Winget command: winget install -e --id WiresharkFoundation.Wireshark"
    Add-Check "INFO" "During install, keep Npcap selected."
}

$scriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
}
else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}

$script:ProjectRoot = [System.IO.Path]::GetFullPath((Join-Path -Path $scriptDir -ChildPath "..\.."))

Write-Host "ATLAS-Gen Windows prerequisite check" -ForegroundColor White
Write-Host ("Project root: {0}" -f $script:ProjectRoot) -ForegroundColor Gray
Write-Host "This script is read-only. It does not install, download, start, stop, delete, move, seed, or modify services." -ForegroundColor Gray

Write-Section "Project Root"
$backendMain = Join-ProjectPath "backend\main.py"
$frontendApp = Join-ProjectPath "frontend\app.py"
if ((Test-Path -LiteralPath $backendMain -PathType Leaf) -and (Test-Path -LiteralPath $frontendApp -PathType Leaf)) {
    Add-Check "OK" "Project root verified: backend/main.py and frontend/app.py found."
}
else {
    Add-Check "FAIL" "Project root verification failed. Run from the repository layout where scripts/windows/install_check.ps1 is two levels below project root."
}

Write-Section "Required Project Files"
$requiredFiles = @(
    "backend\main.py",
    "frontend\app.py",
    "docker-compose.yml",
    "requirements.txt",
    "scripts\startup_check.py",
    "ddos_context_result.json",
    "ml_models\final_decision_tree\final_decision_tree.joblib",
    "ml_models\final_decision_tree\attack_encoder.joblib",
    "ml_models\final_decision_tree\feature_names.joblib",
    "demo_samples\manifest.json",
    "demo_samples\validation_report.json"
)

foreach ($relativePath in $requiredFiles) {
    $fullPath = Join-ProjectPath $relativePath
    if (Test-Path -LiteralPath $fullPath -PathType Leaf) {
        Add-Check "OK" ("Found {0}" -f ($relativePath -replace "\\", "/"))
    }
    else {
        Add-Check "FAIL" ("Missing required file: {0}" -f ($relativePath -replace "\\", "/"))
    }
}

Write-Section "Python"
$pythonCommand = Test-Command "python"
if ($null -eq $pythonCommand) {
    Add-Check "FAIL" "python command not found in PATH. ATLAS-Gen deployment requires Python 3.12.x."
    Add-PythonInstallInstructions
}
else {
    $pythonVersion = Invoke-ExternalCommand -Command "python" -Arguments @("--version")
    if ($pythonVersion.ExitCode -eq 0 -and $pythonVersion.Output -match "Python\s+(\d+)\.(\d+)\.(\d+)") {
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        $patch = [int]$Matches[3]
        if ($major -eq 3 -and $minor -eq 12) {
            Add-Check "OK" ("python is Python {0}.{1}.{2}" -f $major, $minor, $patch)
        }
        else {
            Add-Check "FAIL" ("python is Python {0}.{1}.{2}; ATLAS-Gen deployment expects Python 3.12.x." -f $major, $minor, $patch)
            Add-PythonInstallInstructions
        }
    }
    else {
        Add-Check "WARN" ("python command exists, but version could not be parsed. Output: {0}" -f $pythonVersion.Output)
        Add-PythonInstallInstructions
    }
}

$pyLauncher = Test-Command "py"
if ($null -eq $pyLauncher) {
    Add-Check "INFO" "py launcher not found. This is acceptable if python resolves to Python 3.12.x."
}
else {
    $py312Version = Invoke-ExternalCommand -Command "py" -Arguments @("-3.12", "--version")
    if ($py312Version.ExitCode -eq 0 -and $py312Version.Output -match "Python\s+3\.12\.\d+") {
        Add-Check "OK" ("py -3.12 is available: {0}" -f $py312Version.Output)
    }
    else {
        Add-Check "WARN" ("py launcher exists, but py -3.12 is not available or failed. Output: {0}" -f $py312Version.Output)
    }
}

Write-Section "requirements.txt"
$requirementsPath = Join-ProjectPath "requirements.txt"
if (Test-Path -LiteralPath $requirementsPath -PathType Leaf) {
    try {
        $requirements = Get-Content -LiteralPath $requirementsPath -ErrorAction Stop
        $streamlitListed = $false
        foreach ($line in $requirements) {
            $normalizedLine = ($line -replace "#.*$", "").Trim()
            if ($normalizedLine -match "(?i)^streamlit(\s*(==|>=|<=|~=|>|<).*)?$") {
                $streamlitListed = $true
                break
            }
        }

        if ($streamlitListed) {
            Add-Check "OK" "streamlit is listed in requirements.txt."
        }
        else {
            Add-Check "WARN" "streamlit is required by frontend/app.py but is not listed in requirements.txt. Deployment should use requirements-deploy.txt or add streamlit before packaging."
        }
    }
    catch {
        Add-Check "WARN" ("Could not read requirements.txt: {0}" -f $_.Exception.Message)
    }
}
else {
    Add-Check "FAIL" "requirements.txt is missing."
}

Write-Section "Local venv"
$venvPath = Join-ProjectPath "venv"
if (Test-Path -LiteralPath $venvPath -PathType Container) {
    Add-Check "INFO" "Local venv/ exists on this machine, but it is not portable and must not be shipped."
}
else {
    Add-Check "INFO" "Local venv/ is not present. Installer phase should create a clean venv later."
}

Write-Section "Docker"
$dockerDaemonAvailable = $false
$dockerCommand = Test-Command "docker"
if ($null -eq $dockerCommand) {
    Add-Check "FAIL" "docker command not found. Docker Desktop is required for Neo4j deployment."
    Add-DockerInstallInstructions
}
else {
    $dockerVersion = Invoke-ExternalCommand -Command "docker" -Arguments @("--version")
    if ($dockerVersion.ExitCode -eq 0) {
        Add-Check "OK" ("docker command available: {0}" -f $dockerVersion.Output)
    }
    else {
        Add-Check "WARN" ("docker command exists, but docker --version failed. Output: {0}" -f $dockerVersion.Output)
    }

    $dockerComposeVersion = Invoke-ExternalCommand -Command "docker" -Arguments @("compose", "version")
    if ($dockerComposeVersion.ExitCode -eq 0) {
        Add-Check "OK" ("docker compose available: {0}" -f $dockerComposeVersion.Output)
    }
    else {
        Add-Check "WARN" ("docker compose version failed. Docker Desktop may be incomplete. Output: {0}" -f $dockerComposeVersion.Output)
    }

    $dockerInfo = Invoke-ExternalCommand -Command "docker" -Arguments @("info", "--format", "{{.ServerVersion}}")
    if ($dockerInfo.ExitCode -eq 0 -and $dockerInfo.Output.Trim().Length -gt 0) {
        $dockerDaemonAvailable = $true
        Add-Check "OK" ("Docker daemon is reachable. Server version: {0}" -f $dockerInfo.Output)
    }
    else {
        Add-Check "WARN" "Docker Desktop is installed but daemon is not running. Start Docker Desktop and wait until it says Running."
    }
}

Write-Section "Neo4j"
$composePath = Join-ProjectPath "docker-compose.yml"
if (Test-Path -LiteralPath $composePath -PathType Leaf) {
    Add-Check "OK" "docker-compose.yml found. This check will not run docker compose up/down."
}
else {
    Add-Check "FAIL" "docker-compose.yml missing; Neo4j container definition cannot be verified."
}

if ($dockerDaemonAvailable) {
    $dockerPs = Invoke-ExternalCommand -Command "docker" -Arguments @("ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}")
    if ($dockerPs.ExitCode -eq 0) {
        $neo4jLines = @($dockerPs.Output -split "(`r`n|`n|`r)" | Where-Object { $_ -match "(?i)(neo4j|7474|7687)" })
        if ($neo4jLines.Count -gt 0) {
            Add-Check "OK" ("Running Neo4j-related Docker container(s) visible: {0}" -f ($neo4jLines -join " | "))
        }
        else {
            Add-Check "INFO" "Docker daemon is running, but no Neo4j-related container is visible in docker ps."
        }
    }
    else {
        Add-Check "WARN" ("docker ps failed even though docker info worked. Output: {0}" -f $dockerPs.Output)
    }
}
else {
    Add-Check "INFO" "Skipping docker ps because Docker daemon is not reachable."
}

Add-Check "INFO" "Neo4j graph seed is currently manual: python -m backend.services.load_attack"
Add-Check "INFO" "Neo4j graph seed is currently manual: python -m backend.services.load_transitions"
Add-Check "WARN" "Installer phase must check Neo4j graph counts and seed if empty; this script does not seed Neo4j."

Write-Section "Ollama"
$ollamaCommand = Test-Command "ollama"
$ollamaApiResponding = $false
if ($null -eq $ollamaCommand) {
    Add-Check "FAIL" "ollama command not found. Ollama is required for ATLAS-Gen LLM explanation reports."
    Add-OllamaInstallInstructions
}
else {
    $ollamaVersion = Invoke-ExternalCommand -Command "ollama" -Arguments @("--version")
    if ($ollamaVersion.ExitCode -eq 0) {
        Add-Check "OK" ("ollama command available: {0}" -f $ollamaVersion.Output)
    }
    else {
        Add-Check "WARN" ("ollama command exists, but ollama --version failed. Output: {0}" -f $ollamaVersion.Output)
    }
}

try {
    $ollamaTags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get -TimeoutSec 3 -ErrorAction Stop
    $ollamaApiResponding = $true
    Add-Check "OK" "Ollama API responded at http://127.0.0.1:11434/api/tags."

    $modelNames = @()
    if ($null -ne $ollamaTags.models) {
        foreach ($model in $ollamaTags.models) {
            if ($model.PSObject.Properties.Name -contains "name") {
                $modelNames += [string]$model.name
            }
            elseif ($model.PSObject.Properties.Name -contains "model") {
                $modelNames += [string]$model.model
            }
        }
    }

    if ($modelNames -contains "t-tech/T-lite-it-2.1:q5_0") {
        Add-Check "OK" "Required Ollama model is present: t-tech/T-lite-it-2.1:q5_0"
    }
    else {
        Add-Check "WARN" "Required Ollama model is not listed: t-tech/T-lite-it-2.1:q5_0"
        Add-Check "INFO" "Model install command for later setup: ollama pull t-tech/T-lite-it-2.1:q5_0"
    }
}
catch {
    Add-Check "WARN" ("Ollama API did not respond at http://127.0.0.1:11434/api/tags. Start Ollama before using LLM reports. Error: {0}" -f $_.Exception.Message)
}

Write-Section "Wireshark and Npcap"
$dumpcapCandidates = @(
    "C:\Program Files\Wireshark\dumpcap.exe",
    "C:\Program Files (x86)\Wireshark\dumpcap.exe"
)
$tsharkCandidates = @(
    "C:\Program Files\Wireshark\tshark.exe",
    "C:\Program Files (x86)\Wireshark\tshark.exe"
)

$dumpcapPath = Resolve-Executable -CommandName "dumpcap" -CandidatePaths $dumpcapCandidates
$tsharkPath = Resolve-Executable -CommandName "tshark" -CandidatePaths $tsharkCandidates
$wiresharkInstructionsPrinted = $false

if ($null -ne $dumpcapPath) {
    Add-Check "OK" ("dumpcap found: {0}" -f $dumpcapPath)
    $dumpcapInterfaces = Invoke-ExternalCommand -Command $dumpcapPath -Arguments @("-D")
    if ($dumpcapInterfaces.ExitCode -eq 0) {
        $interfaceLines = @($dumpcapInterfaces.Output -split "(`r`n|`n|`r)" | Where-Object { $_ -match "^\s*\d+\." })
        Add-Check "OK" ("dumpcap -D completed without packet capture. Interfaces detected: {0}" -f $interfaceLines.Count)
    }
    else {
        Add-Check "WARN" ("dumpcap exists, but dumpcap -D failed. Npcap may be missing or not ready. Output: {0}" -f $dumpcapInterfaces.Output)
    }
}
else {
    Add-Check "WARN" "dumpcap not found in PATH or standard Wireshark install paths. Live capture will not be ready."
    Add-WiresharkInstallInstructions
    $wiresharkInstructionsPrinted = $true
}

if ($null -ne $tsharkPath) {
    Add-Check "OK" ("tshark found: {0}" -f $tsharkPath)
}
else {
    Add-Check "WARN" "tshark not found in PATH or standard Wireshark install paths."
    if (-not $wiresharkInstructionsPrinted) {
        Add-WiresharkInstallInstructions
    }
}

Add-Check "INFO" "Without Wireshark/Npcap, CSV/PCAP upload may still work partially, but live capture will not be ready."

Write-Section "Ports"
$portsToCheck = @(
    [pscustomobject]@{ Port = 8000; Name = "backend"; Mode = "app" },
    [pscustomobject]@{ Port = 8501; Name = "Streamlit"; Mode = "app" },
    [pscustomobject]@{ Port = 7474; Name = "Neo4j Browser"; Mode = "neo4j" },
    [pscustomobject]@{ Port = 7687; Name = "Neo4j Bolt"; Mode = "neo4j" },
    [pscustomobject]@{ Port = 11434; Name = "Ollama"; Mode = "ollama" }
)

foreach ($portInfo in $portsToCheck) {
    $portResult = Test-Port -Port $portInfo.Port
    $detailText = if ($portResult.Details.Count -gt 0) { " Details: " + (($portResult.Details | Select-Object -First 3) -join " | ") } else { "" }

    if ($portResult.Listening) {
        switch ($portInfo.Mode) {
            "app" {
                Add-Check "WARN" ("Port {0} ({1}) is already listening. This may be ATLAS-Gen already running or a local conflict.{2}" -f $portInfo.Port, $portInfo.Name, $detailText)
            }
            "neo4j" {
                Add-Check "OK" ("Port {0} ({1}) is listening. This may indicate Neo4j is running.{2}" -f $portInfo.Port, $portInfo.Name, $detailText)
            }
            "ollama" {
                Add-Check "OK" ("Port {0} ({1}) is listening. This may indicate Ollama is running.{2}" -f $portInfo.Port, $portInfo.Name, $detailText)
            }
        }
    }
    else {
        switch ($portInfo.Mode) {
            "app" {
                Add-Check "OK" ("Port {0} ({1}) is free for ATLAS-Gen launcher use." -f $portInfo.Port, $portInfo.Name)
            }
            "neo4j" {
                Add-Check "INFO" ("Port {0} ({1}) is not listening. Neo4j may simply be stopped; launcher/setup should handle this later." -f $portInfo.Port, $portInfo.Name)
            }
            "ollama" {
                if ($ollamaApiResponding) {
                    Add-Check "WARN" "Ollama API responded, but port 11434 was not detected as listening by TCP check."
                }
                else {
                    Add-Check "INFO" "Port 11434 (Ollama) is not listening. Start Ollama before using LLM reports."
                }
            }
        }
    }
}

Write-Section "Runtime Packaging Warnings"
Add-Check "WARN" "Do not ship venv/."
Add-Check "WARN" "Do not ship tmp/."
Add-Check "WARN" "Do not ship *cleanup_quarantine**/."
Add-Check "WARN" "Do not ship data/NF-UQ-NIDS-v2.csv in a public runtime package."
Add-Check "WARN" "Do not ship runtime_data/live_state.sqlite3."
Add-Check "WARN" "Do not ship runtime_data/live_capture/."
Add-Check "WARN" "Do not ship runtime_data/live_exports/."
Add-Check "WARN" "Do not ship runtime_data/config/telegram_runtime_config.json."
Add-Check "WARN" "Do not ship .env or Telegram token/chat_id values."
Add-Check "INFO" "Target install should create clean runtime_data directories."

Write-Section "Interface Portability"
Add-Check "WARN" "Current Live Monitoring has hardcoded NPF fallback IDs from the developer machine. Deployment must use /live/interfaces and dumpcap -D dynamic discovery; manual NPF input is not user-friendly for a public package."

Write-Section "Summary"
$overallStatus = if ($script:FailCount -gt 0) {
    "NOT_READY"
}
elseif ($script:WarnCount -gt 0) {
    "READY_WITH_WARNINGS"
}
else {
    "READY_FOR_SETUP"
}

Write-Host ("OK count: {0}" -f $script:OkCount) -ForegroundColor Green
Write-Host ("WARN count: {0}" -f $script:WarnCount) -ForegroundColor Yellow
Write-Host ("FAIL count: {0}" -f $script:FailCount) -ForegroundColor Red
Write-Host ("Overall status: {0}" -f $overallStatus) -ForegroundColor White

if ($script:FailCount -gt 0) {
    exit 1
}

exit 0

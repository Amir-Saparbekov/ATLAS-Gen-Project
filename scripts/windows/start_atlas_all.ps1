param(
    [string]$InstallRoot,
    [int]$DockerTimeoutSeconds = 120,
    [int]$Neo4jTimeoutSeconds = 120,
    [int]$OllamaTimeoutSeconds = 45,
    [int]$BackendTimeoutSeconds = 90,
    [int]$FrontendTimeoutSeconds = 90,
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:LauncherLogPath = $null
$script:WhatIfMode = [bool]$WhatIf
$script:OllamaModel = "t-tech/T-lite-it-2.1:q5_0"
# Deployment audit note: existing Neo4j / already running container reuse is handled before compose up.
# Stop policy is implemented in stop_atlas_all.ps1: ComposeAction = "ask" and Ask-YesNo keep compose down opt-in only.

function Join-AtlasPath {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string[]]$Parts
    )

    $path = $Root
    foreach ($part in $Parts) {
        $path = Join-Path -Path $path -ChildPath $part
    }
    return $path
}

function Normalize-AtlasPath {
    param([Parameter(Mandatory = $true)][string]$Path)

    return [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
}

function Resolve-AtlasInstallRoot {
    param([string]$Root)

    if (-not [string]::IsNullOrWhiteSpace($Root)) {
        return Normalize-AtlasPath -Path $Root
    }

    $scriptDir = $PSScriptRoot
    if ([string]::IsNullOrWhiteSpace($scriptDir)) {
        $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    }

    return Normalize-AtlasPath -Path (Join-Path -Path $scriptDir -ChildPath "..\..")
}

function Write-AtlasLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR")][string]$Level = "INFO"
    )

    $line = "{0} [{1}] {2}" -f (Get-Date).ToString("s"), $Level, $Message
    if ($Level -eq "ERROR") {
        Write-Host $Message -ForegroundColor Red
    } elseif ($Level -eq "WARN") {
        Write-Host $Message -ForegroundColor Yellow
    } else {
        Write-Host $Message
    }

    if (-not [string]::IsNullOrWhiteSpace($script:LauncherLogPath)) {
        try {
            Add-Content -LiteralPath $script:LauncherLogPath -Value $line -Encoding UTF8
        } catch {
            Write-Host "Не удалось записать launcher log: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function New-AtlasRuntimeDirs {
    param([Parameter(Mandatory = $true)][string]$Root)

    $logsDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_logs")
    $stateDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_state")

    if (-not $script:WhatIfMode) {
        New-Item -ItemType Directory -Force -Path $logsDir | Out-Null
        New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
    }

    return @{
        LogsDir = $logsDir
        StateDir = $stateDir
    }
}

function Get-AtlasPython {
    param([Parameter(Mandatory = $true)][string]$Root)

    $pythonPath = Join-AtlasPath -Root $Root -Parts @("venv", "Scripts", "python.exe")
    if (-not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
        throw "Виртуальное окружение не найдено. Сначала выполните установку зависимостей."
    }
    return $pythonPath
}

function Test-AtlasRequiredFiles {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [switch]$Soft
    )

    $required = @(
        "backend\main.py",
        "frontend\app.py",
        "docker-compose.yml",
        "requirements-deploy.txt",
        "ml_models\final_decision_tree\final_decision_tree.joblib",
        "scripts\startup_check.py"
    )

    $missing = @()
    foreach ($relative in $required) {
        $fullPath = Join-Path -Path $Root -ChildPath $relative
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            $missing += $relative
        }
    }

    if ($missing.Count -gt 0) {
        $message = "Не найдены обязательные файлы ATLAS-Gen: {0}" -f ($missing -join ", ")
        if ($Soft) {
            Write-AtlasLog -Level "WARN" -Message $message
            return $false
        }
        throw $message
    }

    Write-AtlasLog "Обязательные файлы найдены."
    return $true
}

function Get-AtlasPidPath {
    param(
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][string]$Role
    )

    return Join-Path -Path $StateDir -ChildPath ("{0}.pid.json" -f $Role)
}

function Read-AtlasPidMetadata {
    param([Parameter(Mandatory = $true)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }

    try {
        return Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-AtlasLog -Level "WARN" -Message "PID metadata поврежден: $Path"
        return $null
    }
}

function Write-AtlasPidMetadata {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][int]$ProcessId,
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string]$InstallRoot,
        [int]$Port = 0,
        [string]$LogPath = "",
        [int]$WrapperPid = 0
    )

    $processStartTime = $null
    try {
        $processStartTime = (Get-Process -Id $ProcessId -ErrorAction Stop).StartTime.ToUniversalTime().ToString("o")
    } catch {
        $processStartTime = $null
    }

    $metadata = [ordered]@{
        pid = $ProcessId
        role = $Role
        command = $Command
        started_at = (Get-Date).ToUniversalTime().ToString("o")
        process_start_time = $processStartTime
        install_root = (Normalize-AtlasPath -Path $InstallRoot)
        port = $Port
        log_path = $LogPath
    }

    if ($WrapperPid -gt 0) {
        $metadata["wrapper_pid"] = $WrapperPid
    }

    $metadata | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Test-TrackedProcess {
    param(
        $Metadata,
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$InstallRoot
    )

    if ($null -eq $Metadata) {
        return $false
    }
    if ([string]$Metadata.role -ne $Role) {
        return $false
    }
    if ((Normalize-AtlasPath -Path ([string]$Metadata.install_root)) -ne (Normalize-AtlasPath -Path $InstallRoot)) {
        return $false
    }

    $pidValue = [int]$Metadata.pid
    $process = Get-Process -Id $pidValue -ErrorAction SilentlyContinue
    if ($null -eq $process) {
        return $false
    }

    if ($Metadata.PSObject.Properties.Name -contains "process_start_time" -and -not [string]::IsNullOrWhiteSpace([string]$Metadata.process_start_time)) {
        try {
            $recorded = ([datetime]::Parse([string]$Metadata.process_start_time)).ToUniversalTime()
            $actual = $process.StartTime.ToUniversalTime()
            if ([Math]::Abs(($actual - $recorded).TotalSeconds) -gt 3) {
                return $false
            }
        } catch {
            return $false
        }
    }

    return $true
}

function Get-AtlasChildProcessIds {
    param([Parameter(Mandatory = $true)][int]$ParentPid)

    $result = @()
    try {
        $children = @(Get-CimInstance Win32_Process -Filter ("ParentProcessId={0}" -f $ParentPid) -ErrorAction SilentlyContinue)
        foreach ($child in $children) {
            $childPid = [int]$child.ProcessId
            $result += $childPid
            $result += Get-AtlasChildProcessIds -ParentPid $childPid
        }
    } catch {
        return $result
    }

    return $result
}

function Stop-TrackedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$PidPath,
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$InstallRoot
    )

    $metadata = Read-AtlasPidMetadata -Path $PidPath
    if (-not (Test-TrackedProcess -Metadata $metadata -Role $Role -InstallRoot $InstallRoot)) {
        $pidValue = 0
        try { $pidValue = [int]$metadata.pid } catch { $pidValue = 0 }
        if ((Test-Path -LiteralPath $PidPath -PathType Leaf) -and ($pidValue -eq 0 -or $null -eq (Get-Process -Id $pidValue -ErrorAction SilentlyContinue))) {
            Remove-Item -LiteralPath $PidPath -Force
            Write-AtlasLog -Level "WARN" -Message "Удален stale PID file: $PidPath"
        } elseif (Test-Path -LiteralPath $PidPath -PathType Leaf) {
            Write-AtlasLog -Level "WARN" -Message "PID metadata для ${Role} не соответствует tracked процессу. Чужой процесс не будет остановлен."
        }
        return
    }

    $rootPid = [int]$metadata.pid
    $processIds = @(Get-AtlasChildProcessIds -ParentPid $rootPid) + @($rootPid)
    foreach ($processId in ($processIds | Select-Object -Unique)) {
        try {
            Stop-Process -Id $processId -ErrorAction SilentlyContinue
        } catch {
            Write-AtlasLog -Level "WARN" -Message "Не удалось остановить PID ${processId}: $($_.Exception.Message)"
        }
    }

    Start-Sleep -Seconds 2

    foreach ($processId in ($processIds | Select-Object -Unique)) {
        if (Get-Process -Id $processId -ErrorAction SilentlyContinue) {
            try {
                Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
            } catch {
                Write-AtlasLog -Level "WARN" -Message "Не удалось принудительно остановить PID ${processId}: $($_.Exception.Message)"
            }
        }
    }

    if (Test-Path -LiteralPath $PidPath -PathType Leaf) {
        Remove-Item -LiteralPath $PidPath -Force
    }
    Write-AtlasLog "Остановлен tracked процесс ${Role}."
}

function Test-AtlasTcpPort {
    param(
        [string]$HostName = "127.0.0.1",
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 800
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            return $false
        }
        $client.EndConnect($async)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-AtlasPortOwnerPid {
    param([Parameter(Mandatory = $true)][int]$Port)

    try {
        $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop)
        if ($listeners.Count -gt 0) {
            return [int]$listeners[0].OwningProcess
        }
    } catch {
        if (Test-AtlasTcpPort -Port $Port) {
            return -1
        }
    }

    return $null
}

function Wait-AtlasPortFree {
    param(
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutSeconds = 15
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($null -eq (Get-AtlasPortOwnerPid -Port $Port)) {
            return $true
        }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Wait-AtlasHttp {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [int]$TimeoutSeconds = 60
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri $Uri -UseBasicParsing -TimeoutSec 3
            if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 500) {
                return $true
            }
        } catch {
            Start-Sleep -Seconds 2
        }
    }
    return $false
}

function Assert-AtlasPortAvailableForRole {
    param(
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][string]$InstallRoot
    )

    $ownerPid = Get-AtlasPortOwnerPid -Port $Port
    if ($null -eq $ownerPid) {
        return "free"
    }

    $pidPath = Get-AtlasPidPath -StateDir $StateDir -Role $Role
    $metadata = Read-AtlasPidMetadata -Path $pidPath
    if ($ownerPid -gt 0 -and (Test-TrackedProcess -Metadata $metadata -Role $Role -InstallRoot $InstallRoot) -and [int]$metadata.pid -eq $ownerPid) {
        return "tracked"
    }

    if ($ownerPid -gt 0) {
        throw "Порт $Port занят другим процессом (PID $ownerPid). Остановите его вручную или выберите другой порт."
    }
    throw "Порт $Port занят другим процессом. PID определить не удалось. ATLAS-Gen не будет останавливать чужой процесс."
}

function Test-DockerDaemon {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -eq $docker) {
        return $false
    }

    try {
        $output = @(& docker info 1>$null 2>$null)
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Wait-DockerDaemon {
    param([int]$TimeoutSeconds = 120)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-DockerDaemon) {
            return $true
        }
        Start-Sleep -Seconds 3
    }
    return $false
}

function Start-DockerDesktopIfNeeded {
    param([int]$TimeoutSeconds = 120)

    if (Test-DockerDaemon) {
        return $true
    }

    $dockerDesktopPath = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    if (Test-Path -LiteralPath $dockerDesktopPath -PathType Leaf) {
        Write-AtlasLog "Docker daemon недоступен. Пробую запустить Docker Desktop..."
        Start-Process -FilePath $dockerDesktopPath -WindowStyle Hidden | Out-Null
        return (Wait-DockerDaemon -TimeoutSeconds $TimeoutSeconds)
    }

    return $false
}

function Ensure-DockerReady {
    param([int]$TimeoutSeconds = 120)

    Write-AtlasLog "Проверка Docker..."

    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -eq $docker) {
        throw "Docker CLI не найден. Установите Docker Desktop, запустите его вручную и повторите запуск ATLAS-Gen."
    }

    if (-not (Test-DockerDaemon)) {
        Write-AtlasLog -Level "WARN" -Message "Docker daemon недоступен. ATLAS-Gen не запускает Docker Desktop автоматически."
        throw "Docker Desktop не запущен или Docker daemon недоступен. Откройте Docker Desktop вручную, дождитесь статуса Running и повторите запуск ATLAS-Gen."
    }

    try {
        & docker compose version 1>$null 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw "docker compose version returned non-zero exit code"
        }
    } catch {
        throw "Docker Compose недоступен. Установите/обновите Docker Desktop, запустите его вручную и повторите запуск ATLAS-Gen."
    }

    Write-AtlasLog "Docker готов."
}

function ConvertTo-AtlasCommandLineArgument {
    param([AllowNull()][string]$Argument)

    if ($null -eq $Argument) {
        return '""'
    }

    $argumentText = [string]$Argument
    $escaped = $argumentText.Replace('"', '\"')
    if ($escaped.Length -eq 0 -or $escaped -match '[\s"]') {
        return '"' + $escaped + '"'
    }

    return $escaped
}

function Split-AtlasTextLines {
    param([AllowNull()][string]$Text)

    if ([string]::IsNullOrEmpty($Text)) {
        return @()
    }

    return @($Text -split "`r?`n|`r" | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
}

function Write-AtlasCommandLogLine {
    param(
        [Parameter(Mandatory = $true)][string]$LogPath,
        [Parameter(Mandatory = $true)][string]$Level,
        [Parameter(Mandatory = $true)][string]$Line
    )

    Add-Content -LiteralPath $LogPath -Value ("[{0}] {1}" -f $Level, $Line) -Encoding UTF8
}

function Invoke-AtlasNativeCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [string]$DisplayCommand = ""
    )

    if ([string]::IsNullOrWhiteSpace($DisplayCommand)) {
        $DisplayCommand = "$FilePath $($Arguments -join ' ')"
    }

    Add-Content -LiteralPath $LogPath -Value ("`n[{0}] {1}" -f (Get-Date).ToString("s"), $DisplayCommand) -Encoding UTF8

    $resolvedFilePath = $FilePath
    if (-not [System.IO.Path]::IsPathRooted($FilePath)) {
        $command = Get-Command $FilePath -ErrorAction SilentlyContinue
        if ($null -ne $command -and -not [string]::IsNullOrWhiteSpace([string]$command.Source)) {
            $resolvedFilePath = [string]$command.Source
        }
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $resolvedFilePath
    $psi.Arguments = [string]::Join(" ", @($Arguments | ForEach-Object { ConvertTo-AtlasCommandLineArgument -Argument ([string]$_) }))
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $psi
    try {
        $null = $process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $stdout = [string]$stdoutTask.Result
        $stderr = [string]$stderrTask.Result
        $exitCode = [int]$process.ExitCode
    } finally {
        $process.Dispose()
    }

    if ($exitCode -eq 0) {
        foreach ($line in (Split-AtlasTextLines -Text $stdout)) {
            Write-AtlasCommandLogLine -LogPath $LogPath -Level "INFO" -Line ([string]$line)
        }
        foreach ($line in (Split-AtlasTextLines -Text $stderr)) {
            Write-AtlasCommandLogLine -LogPath $LogPath -Level "WARN" -Line ([string]$line)
        }
    } else {
        foreach ($line in (Split-AtlasTextLines -Text $stdout)) {
            Write-AtlasCommandLogLine -LogPath $LogPath -Level "ERROR" -Line ([string]$line)
        }
        foreach ($line in (Split-AtlasTextLines -Text $stderr)) {
            Write-AtlasCommandLogLine -LogPath $LogPath -Level "ERROR" -Line ([string]$line)
        }
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        StdOut = $stdout
        StdErr = $stderr
        DisplayCommand = $DisplayCommand
    }
}

function Invoke-AtlasCommandToLog {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [string]$DisplayCommand = "",
        [switch]$NoThrow
    )

    $result = Invoke-AtlasNativeCommand -FilePath $FilePath -Arguments $Arguments -WorkingDirectory $WorkingDirectory -LogPath $LogPath -DisplayCommand $DisplayCommand
    if ($result.ExitCode -ne 0) {
        if (-not $NoThrow) {
            throw "Команда завершилась с ошибкой $($result.ExitCode): $($result.DisplayCommand)"
        }
    }

    if ($NoThrow) {
        return $result
    }
}

function Get-AtlasObjectPropertyText {
    param(
        [AllowNull()]$Object,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $Object) {
        return ""
    }
    if ($Object.PSObject.Properties.Name -contains $Name) {
        return [string]$Object.$Name
    }
    return ""
}

function Get-AtlasDockerPsJson {
    param([switch]$All)

    $arguments = @("ps", "--format", "{{json .}}")
    if ($All) {
        $arguments = @("ps", "-a", "--format", "{{json .}}")
    }

    try {
        $output = & docker @arguments 2>$null
        if ($LASTEXITCODE -ne 0) {
            return @()
        }
    } catch {
        return @()
    }

    $containers = @()
    foreach ($line in @($output)) {
        $text = ([string]$line).Trim()
        if ([string]::IsNullOrWhiteSpace($text)) {
            continue
        }
        try {
            $containers += ($text | ConvertFrom-Json)
        } catch {
            Write-AtlasLog -Level "WARN" -Message "Не удалось разобрать строку docker ps JSON. Строка пропущена."
        }
    }

    return @($containers)
}

function Get-RunningNeo4jContainers {
    $containers = @()
    foreach ($container in (Get-AtlasDockerPsJson)) {
        $id = Get-AtlasObjectPropertyText -Object $container -Name "ID"
        $image = Get-AtlasObjectPropertyText -Object $container -Name "Image"
        $names = Get-AtlasObjectPropertyText -Object $container -Name "Names"
        $ports = Get-AtlasObjectPropertyText -Object $container -Name "Ports"
        $labels = Get-AtlasObjectPropertyText -Object $container -Name "Labels"

        $isNeo4jImage = ($image -match '(?i)(^|/)neo4j(?::|@|$)')
        $publishesNeo4jPorts = ($ports -match '(^|[^0-9])7474->7474/tcp' -and $ports -match '(^|[^0-9])7687->7687/tcp')
        if (-not ($isNeo4jImage -and $publishesNeo4jPorts)) {
            continue
        }

        $isKnownAtlasNeo4j = (
            $names -eq "atlas-neo4j-product" -or
            $names -match '(?i)(^|[-_])neo4j($|[-_])' -or
            $labels -match '(?i)com\.docker\.compose\.service=neo4j'
        )

        $containers += [pscustomobject]@{
            Id = $id
            Image = $image
            Names = $names
            Ports = $ports
            Labels = $labels
            IsKnownAtlasNeo4j = [bool]$isKnownAtlasNeo4j
        }
    }

    return @($containers)
}

function Test-Neo4jPortsReachable {
    return ((Test-AtlasTcpPort -Port 7474) -and (Test-AtlasTcpPort -Port 7687))
}

function Resolve-Neo4jBeforeCompose {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [int]$TimeoutSeconds = 120
    )

    $neo4jContainers = @(Get-RunningNeo4jContainers)
    if ($neo4jContainers.Count -gt 0) {
        $containerNames = @($neo4jContainers | ForEach-Object { [string]$_.Names }) -join ", "
        if (-not (Test-Neo4jPortsReachable)) {
            Write-AtlasLog -Level "WARN" -Message "Найден running Neo4j container, но ports 7474/7687 еще не готовы. Ожидание готовности..."
            $null = Wait-Neo4j -TimeoutSeconds $TimeoutSeconds
        }
        Write-AtlasLog "Neo4j уже запущен. Используется существующий контейнер."
        Write-AtlasLog "Neo4j container reuse: $containerNames"
        return [pscustomobject]@{
            State = "reused"
            Containers = $neo4jContainers
        }
    }

    $occupiedPorts = @()
    foreach ($port in @(7474, 7687)) {
        $ownerPid = Get-AtlasPortOwnerPid -Port $port
        if ($null -ne $ownerPid) {
            if ($ownerPid -gt 0) {
                $occupiedPorts += ("{0}=PID {1}" -f $port, $ownerPid)
            } else {
                $occupiedPorts += ("{0}=unknown PID" -f $port)
            }
        }
    }

    if ($occupiedPorts.Count -gt 0) {
        Write-AtlasLog -Level "WARN" -Message ("Neo4j ports occupied without usable Neo4j container: {0}" -f ($occupiedPorts -join ", "))
        throw "Порты Neo4j 7474/7687 заняты неизвестным процессом. Освободите порты или остановите конфликтующий сервис."
    }

    return [pscustomobject]@{
        State = "absent"
        Containers = @()
    }
}

function Start-AtlasCompose {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$LauncherLog
    )

    $composeFile = Join-Path -Path $Root -ChildPath "docker-compose.yml"

    Write-AtlasLog "Запуск Neo4j через docker compose..."

    # Важно: НЕ используем --project-name atlas-gen.
    # Текущий рабочий контейнер проекта называется atlas-neo4j-product
    # и управляется обычной командой:
    # docker compose -f docker-compose.yml up -d
    #
    # Использование --project-name atlas-gen создавало второй контейнер
    # вида 24ec3fe80808_atlas-neo4j-product и ломало cold start.
    $result = Invoke-AtlasCommandToLog `
        -FilePath "docker" `
        -Arguments @("compose", "-f", $composeFile, "up", "-d") `
        -WorkingDirectory $Root `
        -LogPath $LauncherLog `
        -DisplayCommand "docker compose -f <InstallRoot>\docker-compose.yml up -d" `
        -NoThrow

    if ($result.ExitCode -eq 0) {
        return
    }

    $combinedOutput = ("{0}`n{1}" -f $result.StdOut, $result.StdErr)

    if ($combinedOutput -match '(?i)(port is already allocated|bind for .*7474|bind for .*7687|address already in use)') {
        try {
            $reuseState = Resolve-Neo4jBeforeCompose -Root $Root -TimeoutSeconds 20
            if ([string]$reuseState.State -eq "reused") {
                Write-AtlasLog -Level "WARN" -Message "docker compose сообщил конфликт port binding, но существующий Neo4j usable. Продолжаю без повторного compose up."
                return
            }
        } catch {
            throw $_.Exception.Message
        }
    }

    throw "docker compose up завершился с ошибкой $($result.ExitCode). Подробности: $LauncherLog"
}

function Wait-Neo4j {
    param([int]$TimeoutSeconds = 120)

    Write-AtlasLog "Ожидание Neo4j ports 7474/7687..."
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $browserReady = Test-AtlasTcpPort -Port 7474
        $boltReady = Test-AtlasTcpPort -Port 7687
        if ($browserReady -and $boltReady) {
            Write-AtlasLog "Neo4j ports готовы: 7474, 7687."
            return $true
        }
        Start-Sleep -Seconds 3
    }

    throw "Neo4j не стал готовым по ports 7474/7687 за отведенное время."
}

function Test-Neo4jGraph {
    param(
        [Parameter(Mandatory = $true)][string]$PythonPath,
        [Parameter(Mandatory = $true)][string]$Root
    )

    # Do not use "python -c" for a multi-line graph check.
    # PowerShell/native quoting can corrupt the inline script and produce:
    # File "<string>", line ...
    # Instead, write a temporary helper under launcher_state and execute it as a file.
    $stateDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_state")
    $helperPath = Join-Path -Path $stateDir -ChildPath "neo4j_graph_check.py"

    if (-not $script:WhatIfMode) {
        New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
    } else {
        Write-AtlasLog -Level "WARN" -Message "WhatIf: Neo4j graph check пропущен."
        return [pscustomobject]@{ state = "unknown"; reason = "whatif mode"; counts = @{} }
    }

    $graphCheckCode = @'
import json
import os
import sys
from pathlib import Path

def emit(state, reason="", counts=None):
    print(json.dumps({"state": state, "reason": reason, "counts": counts or {}}, ensure_ascii=False))

root = Path(os.environ.get("ATLAS_GEN_HOME", ".")).resolve()
compose = root / "docker-compose.yml"

try:
    text = compose.read_text(encoding="utf-8", errors="ignore")
    auth = None

    for line in text.splitlines():
        stripped = line.strip().strip('"').strip("'")
        if "NEO4J_AUTH" in stripped and "=" in stripped:
            auth = stripped.split("=", 1)[1].strip().strip('"').strip("'")
            break

    if not auth or "/" not in auth or auth.lower() == "none":
        emit("unknown", "Neo4j auth config was not resolved from docker-compose.yml")
        sys.exit(0)

    user, password = auth.split("/", 1)

    from neo4j import GraphDatabase

    driver = GraphDatabase.driver("bolt://127.0.0.1:7687", auth=(user, password))
    with driver.session() as session:
        counts = {
            "nodes": session.run("MATCH (n) RETURN count(n) AS c").single()["c"],
            "techniques": session.run("MATCH (n:Technique) RETURN count(n) AS c").single()["c"],
            "tactics": session.run("MATCH (n:Tactic) RETURN count(n) AS c").single()["c"],
            "attack_classes": session.run("MATCH (n:AttackClass) RETURN count(n) AS c").single()["c"],
            "maps_to": session.run("MATCH (:AttackClass)-[r:MAPS_TO]->(:Technique) RETURN count(r) AS c").single()["c"],
            "next_technique": session.run("MATCH (:Technique)-[r:NEXT_TECHNIQUE]->(:Technique) RETURN count(r) AS c").single()["c"],
            "related_technique": session.run("MATCH (:Technique)-[r:RELATED_TECHNIQUE]->(:Technique) RETURN count(r) AS c").single()["c"],
        }
    driver.close()

    if counts["nodes"] == 0:
        emit("empty", counts=counts)
    elif counts["techniques"] > 0 and counts["attack_classes"] > 0 and counts["maps_to"] > 0 and counts["next_technique"] > 0:
        emit("populated", counts=counts)
    else:
        emit("partial", "Graph has ATLAS-Gen-related data missing or incomplete", counts)

except Exception as exc:
    emit("unknown", type(exc).__name__)
'@

    try {
        Set-Content -LiteralPath $helperPath -Value $graphCheckCode -Encoding UTF8
    } catch {
        Write-AtlasLog -Level "WARN" -Message "Не удалось создать Neo4j graph check helper: $($_.Exception.Message)"
        return [pscustomobject]@{ state = "unknown"; reason = "helper write failed"; counts = @{} }
    }

    Push-Location -LiteralPath $Root
    try {
        $output = & $PythonPath $helperPath 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }

    foreach ($line in $output) {
        Write-AtlasLog -Message ("Neo4j graph check: {0}" -f ([string]$line))
    }

    if ($exitCode -ne 0) {
        return [pscustomobject]@{ state = "unknown"; reason = "graph check command failed"; counts = @{} }
    }

    $jsonLine = @($output | Where-Object { ([string]$_).Trim().StartsWith("{") } | Select-Object -Last 1)
    if ($jsonLine.Count -eq 0) {
        return [pscustomobject]@{ state = "unknown"; reason = "graph check returned no JSON"; counts = @{} }
    }

    try {
        return ([string]$jsonLine[0] | ConvertFrom-Json)
    } catch {
        return [pscustomobject]@{ state = "unknown"; reason = "graph check JSON parse failed"; counts = @{} }
    }
}

function Initialize-Neo4jGraphIfEmpty {
    param(
        [Parameter(Mandatory = $true)][string]$PythonPath,
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$SeedLog
    )

    Write-AtlasLog "Проверка графа Neo4j..."
    Add-Content -LiteralPath $SeedLog -Value ("`n[{0}] Neo4j graph check started" -f (Get-Date).ToString("s")) -Encoding UTF8
    $graph = $null
for ($attempt = 1; $attempt -le 12; $attempt++) {
    $graph = Test-Neo4jGraph -PythonPath $PythonPath -Root $Root
    $stateProbe = [string]$graph.state
    $reasonProbe = ""
    if ($graph.PSObject.Properties.Name -contains "reason") {
        $reasonProbe = [string]$graph.reason
    }

    if ($stateProbe -ne "unknown") {
        break
    }

    if ($reasonProbe -notmatch "ServiceUnavailable|SessionExpired|TransientError|Connection|timeout|refused") {
        break
    }

    Write-AtlasLog -Level "WARN" -Message ("Neo4j graph check пока недоступен ({0}). Повтор {1}/12..." -f $reasonProbe, $attempt)
    Start-Sleep -Seconds 5
}
    $state = [string]$graph.state
    $countsText = "{}"
    if ($graph.PSObject.Properties.Name -contains "counts" -and $null -ne $graph.counts) {
        try {
            $countsText = ($graph.counts | ConvertTo-Json -Compress -Depth 5)
        } catch {
            $countsText = "{}"
        }
    }
    Add-Content -LiteralPath $SeedLog -Value ("[{0}] Neo4j graph state: {1}; counts: {2}" -f (Get-Date).ToString("s"), $state, $countsText) -Encoding UTF8

    if ($state -eq "populated") {
        Write-AtlasLog "Граф Neo4j уже заполнен. Seed пропущен."
        Add-Content -LiteralPath $SeedLog -Value ("[{0}] Neo4j seed skipped: graph populated" -f (Get-Date).ToString("s")) -Encoding UTF8
        return
    }

    if ($state -eq "empty") {
        Write-AtlasLog "Граф Neo4j пустой. Выполняется первичная загрузка MITRE/transition graph..."
        Add-Content -LiteralPath $SeedLog -Value ("`n[{0}] Neo4j seed started" -f (Get-Date).ToString("s")) -Encoding UTF8
        Invoke-AtlasCommandToLog -FilePath $PythonPath -Arguments @("-m", "backend.services.load_attack") -WorkingDirectory $Root -LogPath $SeedLog -DisplayCommand "<InstallRoot>\venv\Scripts\python.exe -m backend.services.load_attack"
        Invoke-AtlasCommandToLog -FilePath $PythonPath -Arguments @("-m", "backend.services.load_transitions") -WorkingDirectory $Root -LogPath $SeedLog -DisplayCommand "<InstallRoot>\venv\Scripts\python.exe -m backend.services.load_transitions"
        Write-AtlasLog "Первичная загрузка Neo4j graph завершена."
        return
    }

    $reason = ""
    if ($graph.PSObject.Properties.Name -contains "reason") {
        $reason = [string]$graph.reason
    }
    Write-AtlasLog -Level "WARN" -Message "Состояние графа Neo4j частичное или неизвестное. Автоматический seed пропущен. $reason"
    Add-Content -LiteralPath $SeedLog -Value ("[{0}] Neo4j seed skipped: state={1}; reason={2}" -f (Get-Date).ToString("s"), $state, $reason) -Encoding UTF8
}

function Test-OllamaApi {
    try {
        return Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 3
    } catch {
        return $null
    }
}

function Wait-OllamaApi {
    param([int]$TimeoutSeconds = 45)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $api = Test-OllamaApi
        if ($null -ne $api) {
            return $api
        }
        Start-Sleep -Seconds 2
    }
    return $null
}

function Test-OllamaModel {
    param([Parameter(Mandatory = $true)][string]$ModelName)

    $api = Test-OllamaApi
    if ($null -eq $api) {
        return $false
    }

    foreach ($model in @($api.models)) {
        if (($model.PSObject.Properties.Name -contains "name" -and [string]$model.name -eq $ModelName) -or
            ($model.PSObject.Properties.Name -contains "model" -and [string]$model.model -eq $ModelName)) {
            return $true
        }
    }

    return $false
}

function Start-OllamaIfSafe {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][string]$OllamaLog,
        [int]$TimeoutSeconds = 90
    )

    Write-AtlasLog "Проверка Ollama..."

    $api = Test-OllamaApi
    if ($null -ne $api) {
        Write-AtlasLog "Ollama API доступен."

        $pidPath = Get-AtlasPidPath -StateDir $StateDir -Role "ollama"
        $metadata = Read-AtlasPidMetadata -Path $pidPath

        if ($null -ne $metadata -and -not (Test-TrackedProcess -Metadata $metadata -Role "ollama" -InstallRoot $Root)) {
            $pidValue = 0
            try { $pidValue = [int]$metadata.pid } catch { $pidValue = 0 }

            if ($pidValue -eq 0 -or $null -eq (Get-Process -Id $pidValue -ErrorAction SilentlyContinue)) {
                Remove-Item -LiteralPath $pidPath -Force -ErrorAction SilentlyContinue
            } else {
                Write-AtlasLog -Level "WARN" -Message "PID metadata для Ollama не соответствует tracked процессу. Чужой Ollama не будет остановлен launcher-ом."
            }
        }

        return
    }

    $ollamaCommand = Get-Command ollama -ErrorAction SilentlyContinue
    if ($null -eq $ollamaCommand) {
        throw "Ollama API недоступен, команда ollama не найдена. Установите Ollama и перезапустите запуск ATLAS-Gen."
    }

    $ollamaExe = $ollamaCommand.Source
    if ([string]::IsNullOrWhiteSpace($ollamaExe) -or -not (Test-Path -LiteralPath $ollamaExe -PathType Leaf)) {
        throw "Ollama API недоступен, путь к ollama.exe не найден. Проверьте установку Ollama."
    }

    Write-AtlasLog "Ollama API недоступен. Пробую запустить ollama serve..."

    $stderrLogPath = $OllamaLog -replace '\.log$', '.stderr.log'
    if ($stderrLogPath -eq $OllamaLog) {
        $stderrLogPath = "$OllamaLog.stderr.log"
    }

    Add-Content -LiteralPath $OllamaLog -Value ("`n[{0}] {1} serve" -f (Get-Date).ToString("s"), $ollamaExe) -Encoding UTF8
    Add-Content -LiteralPath $stderrLogPath -Value ("`n[{0}] STDERR for ollama serve" -f (Get-Date).ToString("s")) -Encoding UTF8

    # Запускаем Ollama напрямую, без cmd.exe /c и без сложного shell-redirect.
    # Старый вариант через cmd.exe мог завершаться сразу и не поднимать ollama.exe.
    $process = Start-Process `
        -FilePath $ollamaExe `
        -ArgumentList @("serve") `
        -WorkingDirectory $Root `
        -WindowStyle Hidden `
        -RedirectStandardOutput $OllamaLog `
        -RedirectStandardError $stderrLogPath `
        -PassThru

    Write-AtlasPidMetadata `
        -Path (Get-AtlasPidPath -StateDir $StateDir -Role "ollama") `
        -ProcessId $process.Id `
        -Role "ollama" `
        -Command "ollama serve" `
        -InstallRoot $Root `
        -Port 11434 `
        -LogPath $OllamaLog

    $api = Wait-OllamaApi -TimeoutSeconds $TimeoutSeconds
    if ($null -eq $api) {
        $stillRunning = $null -ne (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)

        if (-not $stillRunning) {
            Write-AtlasLog -Level "ERROR" -Message "Ollama process завершился до readiness. Проверьте logs: $OllamaLog и $stderrLogPath"
        }

        throw "Ollama не стал доступен на http://127.0.0.1:11434/api/tags за отведенное время. Logs: $OllamaLog и $stderrLogPath"
    }

    Write-AtlasLog "Ollama запущен."
}

function Start-AtlasProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$PythonPath,
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][string]$LogPath,
        [Parameter(Mandatory = $true)][string]$ModuleName,
        [Parameter(Mandatory = $true)][string[]]$ModuleArgv,
        [Parameter(Mandatory = $true)][string]$CommandText,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$HealthUri,
        [int]$TimeoutSeconds = 90
    )

    $pidPath = Get-AtlasPidPath -StateDir $StateDir -Role $Role
    $metadata = Read-AtlasPidMetadata -Path $pidPath

    if (Test-TrackedProcess -Metadata $metadata -Role $Role -InstallRoot $Root) {
        if (Wait-AtlasHttp -Uri $HealthUri -TimeoutSeconds 5) {
            Write-AtlasLog ("{0} уже запущен и готов: {1}" -f $Role, $HealthUri)
            return
        }

        Write-AtlasLog -Level "WARN" -Message ("Tracked {0} найден, но health check не готов. Выполняется restart tracked процесса." -f $Role)
        Stop-TrackedProcess -PidPath $pidPath -Role $Role -InstallRoot $Root

        if (-not (Wait-AtlasPortFree -Port $Port -TimeoutSeconds 15)) {
            throw "Порт $Port не освободился после остановки tracked процесса ${Role}."
        }
    } elseif (Test-Path -LiteralPath $pidPath -PathType Leaf) {
        $pidValue = 0
        try { $pidValue = [int]$metadata.pid } catch { $pidValue = 0 }

        if ($pidValue -eq 0 -or $null -eq (Get-Process -Id $pidValue -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $pidPath -Force
            Write-AtlasLog -Level "WARN" -Message "Удален stale PID file: $pidPath"
        } else {
            Write-AtlasLog -Level "WARN" -Message ("PID metadata для {0} не соответствует tracked процессу. Чужой процесс не будет остановлен." -f $Role)
        }
    }

    $portState = Assert-AtlasPortAvailableForRole -Port $Port -Role $Role -StateDir $StateDir -InstallRoot $Root
    if ($portState -eq "tracked") {
        if (Wait-AtlasHttp -Uri $HealthUri -TimeoutSeconds 5) {
            Write-AtlasLog ("{0} готов: {1}" -f $Role, $HealthUri)
            return
        }

        Stop-TrackedProcess -PidPath $pidPath -Role $Role -InstallRoot $Root
    }

    Write-AtlasLog ("Запуск {0}..." -f $Role)

    $stderrLogPath = $LogPath -replace '\.log$', '.stderr.log'
    if ($stderrLogPath -eq $LogPath) {
        $stderrLogPath = "$LogPath.stderr.log"
    }

    Add-Content -LiteralPath $LogPath -Value ("`n[{0}] {1}" -f (Get-Date).ToString("s"), $CommandText) -Encoding UTF8
    Add-Content -LiteralPath $stderrLogPath -Value ("`n[{0}] STDERR for {1}" -f (Get-Date).ToString("s"), $Role) -Encoding UTF8

    # Run service directly as:
    #   python.exe -m uvicorn ...
    #   python.exe -m streamlit ...
    # Do not use multiline python -c runner here. Direct -m startup is simpler and preserves the real service process PID.
    $serviceArgs = @("-m", $ModuleName)
    if ($ModuleArgv.Count -gt 1) {
        $serviceArgs += @($ModuleArgv | Select-Object -Skip 1)
    }

    $process = Start-Process `
        -FilePath $PythonPath `
        -ArgumentList $serviceArgs `
        -WorkingDirectory $Root `
        -WindowStyle Hidden `
        -RedirectStandardOutput $LogPath `
        -RedirectStandardError $stderrLogPath `
        -PassThru

    Write-AtlasPidMetadata `
        -Path $pidPath `
        -ProcessId $process.Id `
        -Role $Role `
        -Command $CommandText `
        -InstallRoot $Root `
        -Port $Port `
        -LogPath $LogPath

    if (-not (Wait-AtlasHttp -Uri $HealthUri -TimeoutSeconds $TimeoutSeconds)) {
        $stillRunning = $null -ne (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)
        if (-not $stillRunning) {
            Write-AtlasLog -Level "ERROR" -Message ("{0} процесс завершился до readiness. Проверьте logs: {1} и {2}" -f $Role, $LogPath, $stderrLogPath)
        }

        throw ("{0} не стал готовым: {1}. Проверьте logs: {2} и {3}" -f $Role, $HealthUri, $LogPath, $stderrLogPath)
    }

    Write-AtlasLog ("{0} готов: {1}" -f $Role, $HealthUri)
}

function Open-AtlasBrowser {
    param([Parameter(Mandatory = $true)][string]$Uri)

    try {
        Start-Process $Uri | Out-Null
    } catch {
        Write-AtlasLog -Level "WARN" -Message "Не удалось открыть браузер автоматически. Откройте вручную: $Uri"
    }
}

function Write-ServicePortStatus {
    foreach ($port in @(7474, 7687, 11434)) {
        $ownerPid = Get-AtlasPortOwnerPid -Port $port
        if ($null -eq $ownerPid) {
            Write-AtlasLog "Порт $port свободен."
        } elseif ($ownerPid -gt 0) {
            Write-AtlasLog "Порт $port уже занят PID $ownerPid. Будет выполнена проверка соответствующего сервиса."
        } else {
            Write-AtlasLog "Порт $port уже занят. PID определить не удалось."
        }
    }
}

try {
    $resolvedRoot = Resolve-AtlasInstallRoot -Root $InstallRoot
    $env:ATLAS_GEN_HOME = $resolvedRoot
    $runtimeDirs = New-AtlasRuntimeDirs -Root $resolvedRoot
    $logsDir = [string]$runtimeDirs.LogsDir
    $stateDir = [string]$runtimeDirs.StateDir

    if (-not $script:WhatIfMode) {
        $script:LauncherLogPath = Join-Path -Path $logsDir -ChildPath "launcher_start.log"
        Add-Content -LiteralPath $script:LauncherLogPath -Value ("`n[{0}] ATLAS-Gen launcher start" -f (Get-Date).ToString("s")) -Encoding UTF8
    }

    Write-AtlasLog "InstallRoot: $resolvedRoot"
    Write-AtlasLog "ATLAS_GEN_HOME установлен для child processes."

    if ($script:WhatIfMode) {
        Write-Host "WhatIf: запуск сервисов не выполняется."
        Test-AtlasRequiredFiles -Root $resolvedRoot -Soft | Out-Null
        $venvPython = Join-AtlasPath -Root $resolvedRoot -Parts @("venv", "Scripts", "python.exe")
        if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
            Write-Host "WhatIf: venv Python найден: $venvPython"
        } else {
            Write-Host "WhatIf: venv Python не найден: $venvPython"
        }
        Write-Host "WhatIf: logs dir: $logsDir"
        Write-Host "WhatIf: state dir: $stateDir"
        Write-Host "WhatIf: docker compose command: docker compose -f <InstallRoot>\docker-compose.yml up -d"
        exit 0
    }

    Test-AtlasRequiredFiles -Root $resolvedRoot | Out-Null
    $pythonPath = Get-AtlasPython -Root $resolvedRoot

    Write-ServicePortStatus

    Ensure-DockerReady -TimeoutSeconds $DockerTimeoutSeconds
    $neo4jState = Resolve-Neo4jBeforeCompose -Root $resolvedRoot -TimeoutSeconds $Neo4jTimeoutSeconds
    if ([string]$neo4jState.State -eq "absent") {
        Start-AtlasCompose -Root $resolvedRoot -LauncherLog $script:LauncherLogPath
        $null = Wait-Neo4j -TimeoutSeconds $Neo4jTimeoutSeconds
    }

    $seedLog = Join-Path -Path $logsDir -ChildPath "neo4j_seed.log"
    Initialize-Neo4jGraphIfEmpty -PythonPath $pythonPath -Root $resolvedRoot -SeedLog $seedLog

    $ollamaLog = Join-Path -Path $logsDir -ChildPath "ollama.log"
    Start-OllamaIfSafe -Root $resolvedRoot -StateDir $stateDir -OllamaLog $ollamaLog -TimeoutSeconds $OllamaTimeoutSeconds
    if (-not (Test-OllamaModel -ModelName $script:OllamaModel)) {
        throw "Модель Ollama не найдена. Выполните команду: ollama pull t-tech/T-lite-it-2.1:q5_0"
    }
    Write-AtlasLog "Модель Ollama найдена: $($script:OllamaModel)"

    $backendLog = Join-Path -Path $logsDir -ChildPath "backend.log"
    Start-AtlasProcess `
        -Role "backend" `
        -PythonPath $pythonPath `
        -Root $resolvedRoot `
        -StateDir $stateDir `
        -LogPath $backendLog `
        -ModuleName "uvicorn" `
        -ModuleArgv @("uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000") `
        -CommandText "<InstallRoot>\venv\Scripts\python.exe -m uvicorn backend.main:app --host 0.0.0.0 --port 8000" `
        -Port 8000 `
        -HealthUri "http://127.0.0.1:8000/health" `
        -TimeoutSeconds $BackendTimeoutSeconds

    $frontendLog = Join-Path -Path $logsDir -ChildPath "frontend.log"
    Start-AtlasProcess `
        -Role "frontend" `
        -PythonPath $pythonPath `
        -Root $resolvedRoot `
        -StateDir $stateDir `
        -LogPath $frontendLog `
        -ModuleName "streamlit" `
        -ModuleArgv @("streamlit", "run", "frontend/app.py", "--server.port", "8501", "--server.headless", "true") `
        -CommandText "<InstallRoot>\venv\Scripts\python.exe -m streamlit run frontend/app.py --server.port 8501 --server.headless true" `
        -Port 8501 `
        -HealthUri "http://127.0.0.1:8501" `
        -TimeoutSeconds $FrontendTimeoutSeconds

    Write-AtlasLog "Frontend готов: http://127.0.0.1:8501"
    Write-AtlasLog "Backend готов: http://127.0.0.1:8000/health"
    Open-AtlasBrowser -Uri "http://127.0.0.1:8501"
    Write-AtlasLog "ATLAS-Gen запущен."
} catch {
    Write-AtlasLog -Level "ERROR" -Message $_.Exception.Message
    exit 1
}




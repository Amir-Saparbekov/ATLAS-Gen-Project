param(
    [string]$InstallRoot,
    [switch]$NonInteractive,
    [ValidateSet("ask", "none", "stop", "down")][string]$ComposeAction = "ask",
    [ValidateSet("ask", "no", "yes")][string]$StopDockerDesktop = "ask",
    [ValidateSet("ask", "no", "yes")][string]$StopOllama = "ask"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:LauncherLogPath = $null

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
            Write-Host "Не удалось записать launcher stop log: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function New-AtlasRuntimeDirs {
    param([Parameter(Mandatory = $true)][string]$Root)

    $logsDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_logs")
    $stateDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_state")

    New-Item -ItemType Directory -Force -Path $logsDir | Out-Null
    New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

    return @{
        LogsDir = $logsDir
        StateDir = $stateDir
    }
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

function Remove-StaleAtlasPid {
    param(
        [Parameter(Mandatory = $true)][string]$PidPath,
        [Parameter(Mandatory = $true)][string]$Role
    )

    if (Test-Path -LiteralPath $PidPath -PathType Leaf) {
        Remove-Item -LiteralPath $PidPath -Force
        Write-AtlasLog -Level "WARN" -Message "Удален stale PID file для ${Role}: $PidPath"
    }
}

function Stop-TrackedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$PidPath,
        [Parameter(Mandatory = $true)][string]$Role,
        [Parameter(Mandatory = $true)][string]$InstallRoot
    )

    $metadata = Read-AtlasPidMetadata -Path $PidPath
    if ($null -eq $metadata) {
        Write-AtlasLog "PID metadata для ${Role} не найден. Пропуск."
        return
    }

    if (-not (Test-TrackedProcess -Metadata $metadata -Role $Role -InstallRoot $InstallRoot)) {
        $pidValue = 0
        try { $pidValue = [int]$metadata.pid } catch { $pidValue = 0 }
        if ($pidValue -eq 0 -or $null -eq (Get-Process -Id $pidValue -ErrorAction SilentlyContinue)) {
            Remove-StaleAtlasPid -PidPath $PidPath -Role $Role
        } else {
            Write-AtlasLog -Level "WARN" -Message "PID metadata для ${Role} не соответствует tracked процессу. Чужой процесс не будет остановлен."
        }
        return
    }

    $rootPid = [int]$metadata.pid
    $processIds = @(Get-AtlasChildProcessIds -ParentPid $rootPid) + @($rootPid)
    $uniqueProcessIds = @($processIds | Select-Object -Unique)

    Write-AtlasLog "Остановка tracked процесса ${Role} (PID $rootPid)..."
    foreach ($processId in $uniqueProcessIds) {
        try {
            $proc = Get-Process -Id $processId -ErrorAction SilentlyContinue
            if ($null -ne $proc -and $proc.MainWindowHandle -ne 0) {
                $null = $proc.CloseMainWindow()
            }
        } catch {
            Write-AtlasLog -Level "WARN" -Message "Не удалось отправить graceful close PID ${processId}: $($_.Exception.Message)"
        }
    }

    Start-Sleep -Seconds 5

    foreach ($processId in $uniqueProcessIds) {
        if (Get-Process -Id $processId -ErrorAction SilentlyContinue) {
            try {
                Stop-Process -Id $processId -Force -ErrorAction SilentlyContinue
            } catch {
                Write-AtlasLog -Level "WARN" -Message "Не удалось остановить PID ${processId}: $($_.Exception.Message)"
            }
        }
    }

    if (Test-Path -LiteralPath $PidPath -PathType Leaf) {
        Remove-Item -LiteralPath $PidPath -Force
    }
    Write-AtlasLog "Остановлен ${Role}."
}

function Ask-YesNo {
    param([Parameter(Mandatory = $true)][string]$Question)

    $answer = Read-Host $Question
    if ([string]::IsNullOrWhiteSpace($answer)) {
        return $false
    }

    return ($answer.Trim().ToLowerInvariant() -in @("y", "yes", "д", "да"))
}

function Invoke-AtlasCommandToLog {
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

    Push-Location -LiteralPath $WorkingDirectory
    try {
        $output = @(& $FilePath @Arguments 2>&1)
        $exitCode = $LASTEXITCODE
    } catch {
        $output = @($_.Exception.Message)
        $exitCode = 1
    } finally {
        Pop-Location
    }

    foreach ($line in $output) {
        if (-not [string]::IsNullOrWhiteSpace([string]$line)) {
            if ($exitCode -eq 0) {
                Add-Content -LiteralPath $LogPath -Value ([string]$line) -Encoding UTF8
            } else {
                Add-Content -LiteralPath $LogPath -Value ("[ERROR] {0}" -f ([string]$line)) -Encoding UTF8
            }
        }
    }

    if ($exitCode -ne 0) {
        throw "Команда завершилась с ошибкой ${exitCode}: $DisplayCommand"
    }
}

function Get-AtlasComposeProjectContainerIds {
    param([Parameter(Mandatory = $true)][string]$ProjectName)

    try {
        $output = & docker ps -a --filter ("label=com.docker.compose.project={0}" -f $ProjectName) --format "{{.ID}}" 2>$null
        if ($LASTEXITCODE -ne 0) {
            return @()
        }
    } catch {
        return @()
    }

    return @($output | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
}

function Invoke-AtlasComposeStop {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][ValidateSet("stop", "down")][string]$Action,
        [Parameter(Mandatory = $true)][string]$LogPath
    )

    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -eq $docker) {
        Write-AtlasLog -Level "WARN" -Message "Docker command не найден. Compose action пропущен."
        return
    }

    $composeFile = Join-Path -Path $Root -ChildPath "docker-compose.yml"
    if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf)) {
        Write-AtlasLog -Level "WARN" -Message "docker-compose.yml не найден. Compose action пропущен."
        return
    }

    if ($Action -eq "down") {
        Write-AtlasLog -Level "WARN" -Message "Выполняется docker compose down для ATLAS-Gen. Volumes не удаляются."
    } else {
        Write-AtlasLog "Выполняется docker compose stop для ATLAS-Gen / Neo4j."
    }

    $composeErrorMessage = $null

    try {
        Invoke-AtlasCommandToLog `
            -FilePath "docker" `
            -Arguments @("compose", "-f", $composeFile, $Action) `
            -WorkingDirectory $Root `
            -LogPath $LogPath `
            -DisplayCommand "docker compose -f <InstallRoot>\docker-compose.yml $Action"

        Write-AtlasLog "docker compose $Action выполнен успешно."
        return
    } catch {
        $composeErrorMessage = $_.Exception.Message
        Write-AtlasLog -Level "WARN" -Message ("docker compose {0} вернул ошибку; проверяю фактическое состояние Neo4j: {1}" -f $Action, $composeErrorMessage)
    }

    $runningNeo4jContainers = @()

    try {
        $dockerPs = @(& docker ps --format "{{.ID}}|{{.Names}}|{{.Image}}|{{.Ports}}" 2>$null)
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $dockerPs) {
                $parts = ([string]$line).Split("|")
                if ($parts.Count -lt 4) {
                    continue
                }

                $containerId = $parts[0]
                $containerName = $parts[1]
                $image = $parts[2]
                $ports = $parts[3]

                $isNeo4jImage = $image -like "neo4j*"
                $hasNeo4jPorts = ($ports -like "*7474->7474*" -and $ports -like "*7687->7687*")
                $looksAtlas = ($containerName -like "*atlas*" -or $containerName -like "*neo4j*")

                if ($isNeo4jImage -and $hasNeo4jPorts -and $looksAtlas) {
                    $runningNeo4jContainers += [pscustomobject]@{
                        Id = $containerId
                        Name = $containerName
                    }
                }
            }
        }
    } catch {
        $runningNeo4jContainers = @()
    }

    if ($runningNeo4jContainers.Count -eq 0) {
        $neo4jPortsOpen = $false

        try {
            $conn7474 = Get-NetTCPConnection -LocalPort 7474 -ErrorAction SilentlyContinue
            $conn7687 = Get-NetTCPConnection -LocalPort 7687 -ErrorAction SilentlyContinue

            if ($null -ne $conn7474 -or $null -ne $conn7687) {
                $neo4jPortsOpen = $true
            }
        } catch {
            $neo4jPortsOpen = $false
        }

        if (-not $neo4jPortsOpen) {
            Write-AtlasLog "Neo4j уже остановлен. docker compose вернул ошибку, но фактическое состояние корректное: контейнер не запущен, порты 7474/7687 закрыты."
            Write-Host "Neo4j остановлен. Контейнер не запущен, порты 7474/7687 закрыты."
            return
        }

        Write-AtlasLog -Level "WARN" -Message "docker compose не выполнился, running Neo4j container не найден, но порты 7474/7687 всё ещё заняты."
        Write-Host "Предупреждение: Neo4j container не найден, но порты 7474/7687 всё ещё заняты. Проверьте конфликтующий процесс."
        return
    }

    $fallbackStopped = 0

    foreach ($container in $runningNeo4jContainers) {
        Write-AtlasLog ("Fallback: остановка Neo4j container {0} ({1})." -f $container.Name, $container.Id)

        try {
            Invoke-AtlasCommandToLog `
                -FilePath "docker" `
                -Arguments @("stop", $container.Id) `
                -WorkingDirectory $Root `
                -LogPath $LogPath `
                -DisplayCommand ("docker stop {0}" -f $container.Name)

            $fallbackStopped += 1
            Write-AtlasLog ("Neo4j container остановлен через fallback: {0}" -f $container.Name)
        } catch {
            Write-AtlasLog -Level "WARN" -Message ("Fallback docker stop не сработал для {0}: {1}" -f $container.Name, $_.Exception.Message)
        }
    }

    if ($fallbackStopped -gt 0) {
        Write-Host "Neo4j container остановлен через fallback docker stop."
        return
    }

    Write-Host ("Предупреждение: Neo4j container не удалось остановить. Подробности в log: {0}" -f $LogPath)
}

function Stop-DockerDesktopIfConfirmed {
    Write-AtlasLog -Level "WARN" -Message "Docker Desktop может использоваться другими проектами."

    $processes = @(Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue)
    if ($processes.Count -eq 0) {
        Write-AtlasLog "Docker Desktop process не найден."
        return
    }

    foreach ($process in $processes) {
        if ($process.MainWindowHandle -ne 0) {
            try {
                $null = $process.CloseMainWindow()
                Write-AtlasLog "Отправлен close signal Docker Desktop PID $($process.Id)."
            } catch {
                Write-AtlasLog -Level "WARN" -Message "Не удалось отправить close signal Docker Desktop PID $($process.Id): $($_.Exception.Message)"
            }
        }
    }

    Start-Sleep -Seconds 8

    $stillRunning = @(Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue)
    if ($stillRunning.Count -eq 0) {
        Write-AtlasLog "Docker Desktop закрыт."
        return
    }

    Write-AtlasLog -Level "WARN" -Message "Docker Desktop всё ещё запущен после close signal. Выполняется принудительная остановка Docker Desktop, потому что пользователь явно подтвердил остановку."

    foreach ($process in $stillRunning) {
        try {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            Write-AtlasLog "Принудительно остановлен Docker Desktop PID $($process.Id)."
        } catch {
            Write-AtlasLog -Level "WARN" -Message "Не удалось принудительно остановить Docker Desktop PID $($process.Id): $($_.Exception.Message)"
        }
    }

        for ($attempt = 1; $attempt -le 5; $attempt++) {
        Start-Sleep -Seconds 3

        $remaining = @(Get-Process -Name "Docker Desktop" -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            Write-AtlasLog "Docker Desktop полностью закрыт."
            break
        }

        Write-AtlasLog -Level "WARN" -Message ("Docker Desktop всё ещё запущен после попытки {0}/5. Повторная остановка..." -f $attempt)

        foreach ($process in $remaining) {
            try {
                Stop-Process -Id $process.Id -Force -ErrorAction Stop
                Write-AtlasLog "Повторно остановлен Docker Desktop PID $($process.Id)."
            } catch {
                Write-AtlasLog -Level "WARN" -Message "Не удалось повторно остановить Docker Desktop PID $($process.Id): $($_.Exception.Message)"
            }
        }
    }
}

function Stop-OllamaIfConfirmed {
    param(
        [Parameter(Mandatory = $true)][string]$StateDir,
        [Parameter(Mandatory = $true)][string]$Root,
        [switch]$AllowUntracked
    )

    $pidPath = Get-AtlasPidPath -StateDir $StateDir -Role "ollama"

    if (Test-Path -LiteralPath $pidPath -PathType Leaf) {
        $metadata = Read-AtlasPidMetadata -Path $pidPath

        if (Test-TrackedProcess -Metadata $metadata -Role "ollama" -InstallRoot $Root) {
            Stop-TrackedProcess -PidPath $pidPath -Role "ollama" -InstallRoot $Root
            return
        }

        $pidValue = 0
        try { $pidValue = [int]$metadata.pid } catch { $pidValue = 0 }

        if ($pidValue -eq 0 -or $null -eq (Get-Process -Id $pidValue -ErrorAction SilentlyContinue)) {
            Remove-StaleAtlasPid -PidPath $pidPath -Role "ollama"
        } else {
            Write-AtlasLog -Level "WARN" -Message "Ollama PID metadata найден, но процесс не прошёл tracked validation. Он не будет остановлен как tracked."
        }
    }

    if (-not $AllowUntracked) {
        Write-AtlasLog -Level "WARN" -Message "Ollama не был запущен этим launcher-ом, поэтому untracked процесс не будет остановлен автоматически."
        return
    }

    $ollamaProcesses = @(Get-Process -Name "ollama" -ErrorAction SilentlyContinue)
    if ($ollamaProcesses.Count -eq 0) {
        Write-AtlasLog "Ollama process не найден."
        return
    }

    Write-AtlasLog -Level "WARN" -Message "Ollama не был запущен этим launcher-ом, но пользователь явно подтвердил остановку. Будут остановлены найденные ollama.exe процессы."

    foreach ($process in $ollamaProcesses) {
        try {
            Stop-Process -Id $process.Id -Force -ErrorAction Stop
            Write-AtlasLog "Остановлен Ollama PID $($process.Id)."
        } catch {
            Write-AtlasLog -Level "WARN" -Message "Не удалось остановить Ollama PID $($process.Id): $($_.Exception.Message)"
        }
    }
}

try {
    $resolvedRoot = Resolve-AtlasInstallRoot -Root $InstallRoot
    $env:ATLAS_GEN_HOME = $resolvedRoot
    $runtimeDirs = New-AtlasRuntimeDirs -Root $resolvedRoot
    $logsDir = [string]$runtimeDirs.LogsDir
    $stateDir = [string]$runtimeDirs.StateDir
    $script:LauncherLogPath = Join-Path -Path $logsDir -ChildPath "launcher_stop.log"
    Add-Content -LiteralPath $script:LauncherLogPath -Value ("`n[{0}] ATLAS-Gen launcher stop" -f (Get-Date).ToString("s")) -Encoding UTF8

    Write-AtlasLog "InstallRoot: $resolvedRoot"
    Write-AtlasLog "ATLAS_GEN_HOME установлен для текущего процесса."

    Stop-TrackedProcess -PidPath (Get-AtlasPidPath -StateDir $stateDir -Role "frontend") -Role "frontend" -InstallRoot $resolvedRoot
    Stop-TrackedProcess -PidPath (Get-AtlasPidPath -StateDir $stateDir -Role "backend") -Role "backend" -InstallRoot $resolvedRoot

    $effectiveComposeAction = $ComposeAction
    if ($NonInteractive -and $effectiveComposeAction -eq "ask") {
        $effectiveComposeAction = "none"
    }
    if (-not $NonInteractive -and $effectiveComposeAction -eq "ask") {
        if (Ask-YesNo -Question "Остановить контейнеры ATLAS-Gen / Neo4j через docker compose? [y/N]") {
            $effectiveComposeAction = "stop"
        } else {
            $effectiveComposeAction = "none"
        }
    }
    if ($effectiveComposeAction -eq "stop" -or $effectiveComposeAction -eq "down") {
        Invoke-AtlasComposeStop -Root $resolvedRoot -Action $effectiveComposeAction -LogPath $script:LauncherLogPath
    } else {
        Write-AtlasLog "Docker compose action пропущен."
    }

    # Docker Desktop как приложение не управляется ATLAS-Gen stop script.
    # Скрипт останавливает только проектные сервисы: backend, frontend, Neo4j/docker compose и Ollama.
    # Docker Desktop может использоваться другими проектами и на Windows может автоматически перезапускаться.
    if ($StopDockerDesktop -eq "yes") {
        Write-AtlasLog -Level "WARN" -Message "Закрытие Docker Desktop приложением ATLAS-Gen отключено. При необходимости закройте Docker Desktop вручную."
        Write-Host "Docker Desktop не закрывается этим скриптом. Если нужно полностью выключить Docker Desktop, закройте его вручную."
    } else {
        Write-AtlasLog "Docker Desktop не управляется stop script и оставлен как есть."
    }

    $effectiveStopOllama = $StopOllama
    if ($NonInteractive -and $effectiveStopOllama -eq "ask") {
        $effectiveStopOllama = "no"
    }
    if (-not $NonInteractive -and $effectiveStopOllama -eq "ask") {
        if (Ask-YesNo -Question "Остановить Ollama? Это может повлиять на другие проекты, которые используют Ollama. [y/N]") {
            $effectiveStopOllama = "yes"
        } else {
            $effectiveStopOllama = "no"
        }
    }
    if ($effectiveStopOllama -eq "yes") {
        Stop-OllamaIfConfirmed -StateDir $stateDir -Root $resolvedRoot -AllowUntracked
    } else {
        Write-AtlasLog "Ollama оставлен запущенным."
    }

    Write-AtlasLog "ATLAS-Gen stop script завершен."
} catch {
    Write-AtlasLog -Level "ERROR" -Message $_.Exception.Message
    exit 1
}



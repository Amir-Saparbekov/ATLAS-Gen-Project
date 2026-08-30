param(
    [string]$InstallRoot,
    [switch]$CheckOnly,
    [switch]$CreateVenv,
    [switch]$InstallPythonDeps,
    [switch]$PullOllamaModel,
    [switch]$NonInteractive,
    [switch]$Force,
    [switch]$SkipExternalChecks
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:Results = New-Object System.Collections.ArrayList
$script:SetupLogPath = $null
$script:HardBlocker = $false
$script:OllamaModel = "t-tech/T-lite-it-2.1:q5_0"
$script:DockerDaemonAvailable = $false

function Normalize-AtlasPath {
    param([Parameter(Mandatory = $true)][string]$Path)

    return [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
}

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

function Redact-SetupText {
    param([AllowNull()][string]$Text)

    if ($null -eq $Text) {
        return ""
    }

    $clean = [string]$Text
    $clean = $clean -replace '(?i)(NEO4J_AUTH\s*[:=]\s*)\S+', '$1<redacted>'
    $clean = $clean -replace '(?i)(bot[_-]?token\s*[:=]\s*)\S+', '$1<redacted>'
    $clean = $clean -replace '(?i)(chat[_-]?id\s*[:=]\s*)\S+', '$1<redacted>'
    $clean = $clean -replace '(?i)(api[_-]?key\s*[:=]\s*)\S+', '$1<redacted>'
    $clean = $clean -replace '(?i)(password\s*[:=]\s*)\S+', '$1<redacted>'
    $clean = $clean -replace '(?i)(token\s*[:=]\s*)\S+', '$1<redacted>'
    return $clean
}

function Write-SetupLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("INFO", "WARN", "ERROR", "OK", "SKIP")][string]$Level = "INFO"
    )

    $clean = Redact-SetupText -Text $Message
    $line = "{0} [{1}] {2}" -f (Get-Date).ToString("s"), $Level, $clean

    $color = "Gray"
    if ($Level -eq "OK") { $color = "Green" }
    elseif ($Level -eq "WARN") { $color = "Yellow" }
    elseif ($Level -eq "ERROR") { $color = "Red" }
    elseif ($Level -eq "SKIP") { $color = "DarkGray" }

    Write-Host $clean -ForegroundColor $color

    if (-not [string]::IsNullOrWhiteSpace($script:SetupLogPath)) {
        try {
            Add-Content -LiteralPath $script:SetupLogPath -Value $line -Encoding UTF8
        } catch {
            Write-Host ("Не удалось записать setup log: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}

function Write-SetupSection {
    param([Parameter(Mandatory = $true)][string]$Title)

    Write-Host ""
    Write-Host ("=== {0} ===" -f $Title) -ForegroundColor Cyan
    if (-not [string]::IsNullOrWhiteSpace($script:SetupLogPath)) {
        Add-Content -LiteralPath $script:SetupLogPath -Value "" -Encoding UTF8
        Add-Content -LiteralPath $script:SetupLogPath -Value ("=== {0} ===" -f $Title) -Encoding UTF8
    }
}

function Add-SetupResult {
    param(
        [Parameter(Mandatory = $true)][ValidateSet("OK", "WARN", "FAIL", "SKIP")][string]$Status,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Detail,
        [switch]$Hard
    )

    $result = [pscustomobject]@{
        Status = $Status
        Name = $Name
        Detail = Redact-SetupText -Text $Detail
        Hard = [bool]$Hard
    }
    $null = $script:Results.Add($result)

    if ($Status -eq "FAIL" -and $Hard) {
        $script:HardBlocker = $true
    }

    $level = "INFO"
    if ($Status -eq "OK") { $level = "OK" }
    elseif ($Status -eq "WARN") { $level = "WARN" }
    elseif ($Status -eq "FAIL") { $level = "ERROR" }
    elseif ($Status -eq "SKIP") { $level = "SKIP" }

    Write-SetupLog -Level $level -Message ("[{0}] {1}: {2}" -f $Status, $Name, $Detail)
}

function Confirm-SetupAction {
    param([Parameter(Mandatory = $true)][string]$Question)

    if ($Force) {
        return $true
    }
    if ($NonInteractive) {
        return $false
    }

    $answer = Read-Host ($Question + " [y/N]")
    return ($answer -match '^(?i:y|yes|д|да)$')
}

function Invoke-SetupCommand {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = ""
    )

    $pushed = $false
    try {
        if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
            Push-Location -LiteralPath $WorkingDirectory
            $pushed = $true
        }

        $output = & $FilePath @Arguments 2>&1
        $exitCode = [int]$LASTEXITCODE
        return [pscustomobject]@{
            ExitCode = $exitCode
            Output = Redact-SetupText -Text (($output | Out-String).Trim())
        }
    } catch {
        return [pscustomobject]@{
            ExitCode = 9999
            Output = Redact-SetupText -Text $_.Exception.Message
        }
    } finally {
        if ($pushed) {
            Pop-Location
        }
    }
}

function Resolve-Executable {
    param(
        [string]$EnvVarName,
        [Parameter(Mandatory = $true)][string]$CommandName,
        [string[]]$CandidatePaths = @()
    )

    if (-not [string]::IsNullOrWhiteSpace($EnvVarName)) {
        $envValue = [Environment]::GetEnvironmentVariable($EnvVarName, "Process")
        if (-not [string]::IsNullOrWhiteSpace($envValue) -and (Test-Path -LiteralPath $envValue -PathType Leaf)) {
            return [pscustomobject]@{ Path = $envValue; Source = $EnvVarName }
        }
    }

    $command = Get-Command -Name $CommandName -ErrorAction SilentlyContinue
    if ($null -ne $command -and -not [string]::IsNullOrWhiteSpace($command.Source)) {
        return [pscustomobject]@{ Path = $command.Source; Source = "PATH" }
    }

    foreach ($candidate in $CandidatePaths) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return [pscustomobject]@{ Path = $candidate; Source = "standard path" }
        }
    }

    return $null
}

function Test-TcpPort {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port,
        [int]$TimeoutMs = 700
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-ObjectPropertyText {
    param(
        [AllowNull()][object]$Object,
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

function Test-WindowsCompatibility {
    Write-SetupSection "Windows"

    if ([Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        Add-SetupResult "OK" "Windows" ("OS version: {0}" -f [Environment]::OSVersion.Version)
    } else {
        Add-SetupResult "FAIL" "Windows" "Этот setup script предназначен для Windows." -Hard
    }

    if ([Environment]::Is64BitOperatingSystem) {
        Add-SetupResult "OK" "Architecture" "64-bit OS detected."
    } else {
        Add-SetupResult "FAIL" "Architecture" "ATLAS-Gen deployment expects 64-bit Windows." -Hard
    }

    if ([Environment]::Is64BitProcess) {
        Add-SetupResult "OK" "PowerShell process" "64-bit PowerShell process."
    } else {
        Add-SetupResult "WARN" "PowerShell process" "PowerShell process is 32-bit; use 64-bit PowerShell for setup."
    }
}

function Test-PowerShellCompatibility {
    Write-SetupSection "PowerShell"

    $version = $PSVersionTable.PSVersion
    if ($version.Major -gt 5 -or ($version.Major -eq 5 -and $version.Minor -ge 1)) {
        Add-SetupResult "OK" "PowerShell" ("PowerShell version: {0}" -f $version)
    } else {
        Add-SetupResult "FAIL" "PowerShell" ("PowerShell 5.1+ required, current version: {0}" -f $version) -Hard
    }
}

function Set-AtlasEnvironment {
    param([Parameter(Mandatory = $true)][string]$Root)

    $env:ATLAS_GEN_HOME = $Root
    Add-SetupResult "OK" "ATLAS_GEN_HOME" "ATLAS_GEN_HOME установлен только для текущего setup process и child commands."
}

function Test-ProjectFiles {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "Project files"
    $ok = $true
    $required = @(
        [pscustomobject]@{ Relative = "backend\main.py"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "frontend\app.py"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "docker-compose.yml"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "requirements-deploy.txt"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "scripts\startup_check.py"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "scripts\windows\start_atlas_all.ps1"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "scripts\windows\stop_atlas_all.ps1"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "ml_models\final_decision_tree\final_decision_tree.joblib"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "ml_models\final_decision_tree\attack_encoder.joblib"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "ml_models\final_decision_tree\feature_names.joblib"; Kind = "Leaf" },
        [pscustomobject]@{ Relative = "demo_samples"; Kind = "Container" },
        [pscustomobject]@{ Relative = "demo_samples_csv"; Kind = "Container" }
    )

    foreach ($item in $required) {
        $path = Join-Path -Path $Root -ChildPath $item.Relative
        if (Test-Path -LiteralPath $path -PathType $item.Kind) {
            Add-SetupResult "OK" ($item.Relative -replace "\\", "/") "Found."
        } else {
            $ok = $false
            Add-SetupResult "FAIL" ($item.Relative -replace "\\", "/") "Missing required project path." -Hard
        }
    }

    return $ok
}

function Test-InstallRootPermissions {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "InstallRoot"
    Add-SetupResult "OK" "InstallRoot" $Root

    $normalized = (Normalize-AtlasPath -Path $Root).ToLowerInvariant()
    $programFiles = @()
    $pf = [Environment]::GetFolderPath("ProgramFiles")
    if (-not [string]::IsNullOrWhiteSpace($pf)) { $programFiles += (Normalize-AtlasPath -Path $pf).ToLowerInvariant() }
    $pf86 = [Environment]::GetFolderPath("ProgramFilesX86")
    if (-not [string]::IsNullOrWhiteSpace($pf86)) { $programFiles += (Normalize-AtlasPath -Path $pf86).ToLowerInvariant() }

    $underProgramFiles = $false
    foreach ($base in $programFiles) {
        if ($normalized.StartsWith($base)) {
            $underProgramFiles = $true
        }
    }

    if ($underProgramFiles) {
        Add-SetupResult "WARN" "InstallRoot permissions" "InstallRoot находится под Program Files; runtime_data/venv могут требовать elevated write permissions. Для portable deployment лучше user-writable folder."
    } else {
        Add-SetupResult "OK" "InstallRoot permissions" "InstallRoot не находится под Program Files."
    }
}

function Initialize-RuntimeDirs {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "Runtime directories"
    $runtimeRoot = Join-AtlasPath -Root $Root -Parts @("runtime_data")
    $setupLogsDir = Join-AtlasPath -Root $Root -Parts @("runtime_data", "setup_logs")

    if ($CheckOnly) {
        if (Test-Path -LiteralPath $setupLogsDir -PathType Container) {
            $script:SetupLogPath = Join-Path -Path $setupLogsDir -ChildPath "setup_env.log"
            Write-SetupLog -Message "CheckOnly: используется существующий setup log directory; новые runtime dirs не создаются."
        } else {
            Add-SetupResult "SKIP" "runtime_data" "CheckOnly: runtime dirs не создаются."
        }
        return
    }

    $dirs = @(
        $runtimeRoot,
        $setupLogsDir,
        (Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_logs")),
        (Join-AtlasPath -Root $Root -Parts @("runtime_data", "launcher_state")),
        (Join-AtlasPath -Root $Root -Parts @("runtime_data", "live_capture")),
        (Join-AtlasPath -Root $Root -Parts @("runtime_data", "live_exports")),
        (Join-AtlasPath -Root $Root -Parts @("runtime_data", "frontend_state"))
    )

    foreach ($dir in $dirs) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Add-SetupResult "OK" ($dir.Replace($Root, "InstallRoot")) "Directory ready."
    }

    $script:SetupLogPath = Join-Path -Path $setupLogsDir -ChildPath "setup_env.log"
    Add-Content -LiteralPath $script:SetupLogPath -Value ("`n[{0}] ATLAS-Gen setup environment" -f (Get-Date).ToString("s")) -Encoding UTF8
    Write-SetupLog -Message "Setup log: InstallRoot\runtime_data\setup_logs\setup_env.log"
}

function Test-MLArtifacts {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "ML artifacts"
    $artifacts = @(
        "ml_models\final_decision_tree\final_decision_tree.joblib",
        "ml_models\final_decision_tree\attack_encoder.joblib",
        "ml_models\final_decision_tree\feature_names.joblib"
    )

    foreach ($relative in $artifacts) {
        $path = Join-Path -Path $Root -ChildPath $relative
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            Add-SetupResult "FAIL" ($relative -replace "\\", "/") "ML artifact missing." -Hard
            continue
        }

        $item = Get-Item -LiteralPath $path
        if ($item.Length -gt 0) {
            Add-SetupResult "OK" ($relative -replace "\\", "/") ("Size: {0} bytes." -f $item.Length)
        } else {
            Add-SetupResult "FAIL" ($relative -replace "\\", "/") "ML artifact is empty." -Hard
        }
    }
}

function Test-DemoSamples {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "Demo samples"
    $demoDir = Join-Path -Path $Root -ChildPath "demo_samples"
    if (-not (Test-Path -LiteralPath $demoDir -PathType Container)) {
        Add-SetupResult "FAIL" "demo_samples" "Directory missing." -Hard
        return
    }

    $expected = @(
        "manifest.json",
        "benign_01.json",
        "bot_01.json",
        "bruteforce_01.json",
        "ddos_01.json",
        "dos_01.json",
        "password_01.json",
        "reconnaissance_01.json",
        "scanning_01.json"
    )

    foreach ($name in $expected) {
        $path = Join-Path -Path $demoDir -ChildPath $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Add-SetupResult "OK" ("demo_samples/{0}" -f $name) "Found."
        } else {
            Add-SetupResult "FAIL" ("demo_samples/{0}" -f $name) "Missing demo sample file." -Hard
        }
    }

    $validationPath = Join-Path -Path $demoDir -ChildPath "validation_report.json"
    if (Test-Path -LiteralPath $validationPath -PathType Leaf) {
        try {
            $validation = Get-Content -LiteralPath $validationPath -Raw -Encoding UTF8 | ConvertFrom-Json
            $total = [int](Get-ObjectPropertyText -Object $validation -Name "total")
            $matched = [int](Get-ObjectPropertyText -Object $validation -Name "matched")
            $failed = [int](Get-ObjectPropertyText -Object $validation -Name "failed")
            if ($total -eq 8 -and $matched -eq 8 -and $failed -eq 0) {
                Add-SetupResult "OK" "demo_samples/validation_report.json" "Validation report says 8/8 matched."
            } else {
                Add-SetupResult "WARN" "demo_samples/validation_report.json" ("Unexpected validation summary: total={0}, matched={1}, failed={2}." -f $total, $matched, $failed)
            }
        } catch {
            Add-SetupResult "WARN" "demo_samples/validation_report.json" ("Could not parse validation report: {0}" -f $_.Exception.Message)
        }
    } else {
        Add-SetupResult "WARN" "demo_samples/validation_report.json" "Validation report missing."
    }
}

function Test-DemoCsvSamples {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "Demo CSV samples"
    $csvDir = Join-Path -Path $Root -ChildPath "demo_samples_csv"
    if (-not (Test-Path -LiteralPath $csvDir -PathType Container)) {
        Add-SetupResult "FAIL" "demo_samples_csv" "Directory missing." -Hard
        return
    }

    $expected = @("all_classes.csv", "all_classes_reference.json", "all_classes_unlabeled.csv", "sample.csv")
    foreach ($name in $expected) {
        $path = Join-Path -Path $csvDir -ChildPath $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Add-SetupResult "OK" ("demo_samples_csv/{0}" -f $name) "Found."
        } else {
            Add-SetupResult "WARN" ("demo_samples_csv/{0}" -f $name) "Recommended CSV demo file missing."
        }
    }
}

function Test-StartStopScripts {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "Launcher scripts"
    foreach ($relative in @("scripts\windows\start_atlas_all.ps1", "scripts\windows\stop_atlas_all.ps1")) {
        $path = Join-Path -Path $Root -ChildPath $relative
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Add-SetupResult "OK" ($relative -replace "\\", "/") "Found."
        } else {
            Add-SetupResult "FAIL" ($relative -replace "\\", "/") "Required launcher script missing." -Hard
        }
    }
}

function Resolve-Python312 {
    $pyResult = Invoke-SetupCommand -FilePath "py" -Arguments @("-3.12", "--version")
    if ($pyResult.ExitCode -eq 0 -and $pyResult.Output -match "Python\s+(3\.12\.\d+)") {
        return [pscustomobject]@{
            Found = $true
            FilePath = "py"
            PrefixArgs = @("-3.12")
            Version = $Matches[1]
            Source = "py -3.12"
        }
    }

    $pythonResult = Invoke-SetupCommand -FilePath "python" -Arguments @("--version")
    if ($pythonResult.ExitCode -eq 0 -and $pythonResult.Output -match "Python\s+(3\.12\.\d+)") {
        return [pscustomobject]@{
            Found = $true
            FilePath = "python"
            PrefixArgs = @()
            Version = $Matches[1]
            Source = "python"
        }
    }

    return [pscustomobject]@{
        Found = $false
        FilePath = ""
        PrefixArgs = @()
        Version = ""
        Source = ""
    }
}

function Test-Python312 {
    Write-SetupSection "Python 3.12"
    $python = Resolve-Python312

    if ($python.Found) {
        Add-SetupResult "OK" "Python 3.12" ("{0} resolved to Python {1}." -f $python.Source, $python.Version)
    } else {
        $message = "Python 3.12.x не найден. Установите: winget install -e --id Python.Python.3.12"
        if ($CreateVenv -or $InstallPythonDeps) {
            Add-SetupResult "FAIL" "Python 3.12" $message -Hard
        } else {
            Add-SetupResult "WARN" "Python 3.12" $message
        }
    }

    return $python
}

function Test-VenvPython {
    param(
        [Parameter(Mandatory = $true)][string]$VenvPython,
        [switch]$HardWhenInvalid
    )

    if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
        if ($HardWhenInvalid) {
            Add-SetupResult "FAIL" "venv Python" "venv Python missing." -Hard
        } else {
            Add-SetupResult "WARN" "venv Python" "venv Python missing."
        }
        return $false
    }

    $version = Invoke-SetupCommand -FilePath $VenvPython -Arguments @("--version")
    if ($version.ExitCode -eq 0 -and $version.Output -match "Python\s+3\.12\.\d+") {
        Add-SetupResult "OK" "venv Python" $version.Output
        return $true
    }

    if ($HardWhenInvalid) {
        Add-SetupResult "FAIL" "venv Python" ("venv exists but is not Python 3.12.x. Output: {0}" -f $version.Output) -Hard
    } else {
        Add-SetupResult "WARN" "venv Python" ("venv exists but is not Python 3.12.x. Output: {0}" -f $version.Output)
    }
    return $false
}

function Initialize-Venv {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][object]$PythonInfo
    )

    Write-SetupSection "Virtual environment"
    $venvPath = Join-AtlasPath -Root $Root -Parts @("venv")
    $venvPython = Join-AtlasPath -Root $Root -Parts @("venv", "Scripts", "python.exe")

    if (Test-Path -LiteralPath $venvPath -PathType Container) {
        Add-SetupResult "OK" "venv" "InstallRoot\venv exists; it will not be recreated or deleted."
        $valid = Test-VenvPython -VenvPython $venvPython -HardWhenInvalid:($CreateVenv -or $InstallPythonDeps)
        return [pscustomobject]@{ Exists = $true; Ready = $valid; Path = $venvPath; Python = $venvPython }
    }

    if ($CheckOnly) {
        Add-SetupResult "SKIP" "venv" "CheckOnly: venv creation skipped."
        return [pscustomobject]@{ Exists = $false; Ready = $false; Path = $venvPath; Python = $venvPython }
    }

    $shouldCreate = $false
    if ($CreateVenv) {
        if ($NonInteractive -or $Force) {
            $shouldCreate = $true
        } else {
            $shouldCreate = Confirm-SetupAction -Question "venv отсутствует. Создать InstallRoot\venv?"
        }
    } elseif (-not $NonInteractive) {
        $shouldCreate = Confirm-SetupAction -Question "venv отсутствует. Создать InstallRoot\venv?"
    } else {
        Add-SetupResult "SKIP" "venv" "NonInteractive: venv отсутствует, -CreateVenv не передан."
    }

    if (-not $shouldCreate) {
        if ($CreateVenv) {
            Add-SetupResult "SKIP" "venv" "venv creation was requested but not confirmed."
        }
        return [pscustomobject]@{ Exists = $false; Ready = $false; Path = $venvPath; Python = $venvPython }
    }

    if (-not $PythonInfo.Found) {
        Add-SetupResult "FAIL" "venv" "Нельзя создать venv: Python 3.12.x не найден. Установите: winget install -e --id Python.Python.3.12" -Hard
        return [pscustomobject]@{ Exists = $false; Ready = $false; Path = $venvPath; Python = $venvPython }
    }

    $cmdArgs = @()
    foreach ($arg in @($PythonInfo.PrefixArgs)) { $cmdArgs += [string]$arg }
    $cmdArgs += "-m"
    $cmdArgs += "venv"
    $cmdArgs += $venvPath

    Add-SetupResult "OK" "venv create" ("Running: {0} {1}" -f $PythonInfo.FilePath, (($cmdArgs | ForEach-Object { if ($_ -eq $venvPath) { "InstallRoot\venv" } else { $_ } }) -join " "))
    $result = Invoke-SetupCommand -FilePath $PythonInfo.FilePath -Arguments $cmdArgs -WorkingDirectory $Root
    if ($result.ExitCode -ne 0) {
        Add-SetupResult "FAIL" "venv create" ("venv creation failed: {0}" -f $result.Output) -Hard
        return [pscustomobject]@{ Exists = $false; Ready = $false; Path = $venvPath; Python = $venvPython }
    }

    Add-SetupResult "OK" "venv create" "InstallRoot\venv created."
    $validAfterCreate = Test-VenvPython -VenvPython $venvPython -HardWhenInvalid
    return [pscustomobject]@{ Exists = $true; Ready = $validAfterCreate; Path = $venvPath; Python = $venvPython }
}

function Test-PythonPackageImports {
    param([Parameter(Mandatory = $true)][string]$VenvPython)

    Write-SetupSection "Python package imports"
    if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
        Add-SetupResult "SKIP" "Python imports" "venv Python not found; import verification skipped."
        return [pscustomobject]@{ Ok = $false; Missing = @("venv") }
    }

    $modules = @("fastapi", "uvicorn", "streamlit", "pandas", "numpy", "sklearn", "joblib", "neo4j", "requests", "httpx", "pydantic", "dotenv", "multipart")
    $moduleText = $modules -join " "
    $codeTemplate = 'import importlib.util,sys; mods=''__MODULES__''.split(); missing=[m for m in mods if importlib.util.find_spec(m) is None]; print('',''.join(missing)); sys.exit(1 if missing else 0)'
    $code = $codeTemplate.Replace("__MODULES__", $moduleText)
    $result = Invoke-SetupCommand -FilePath $VenvPython -Arguments @("-c", $code)

    if ($result.ExitCode -eq 0) {
        Add-SetupResult "OK" "Python imports" "Required deployment imports are available in venv."
        return [pscustomobject]@{ Ok = $true; Missing = @() }
    }

    $missing = @()
    $missingText = ([string]$result.Output).Trim()
    if (-not [string]::IsNullOrWhiteSpace($missingText)) {
        $missing = @($missingText -split "," | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    if ($missing.Count -eq 0) {
        $missing = @("unknown")
    }
    Add-SetupResult "WARN" "Python imports" ("Missing imports in venv: {0}" -f ($missing -join ", "))
    return [pscustomobject]@{ Ok = $false; Missing = $missing }
}

function Test-PipCheck {
    param(
        [Parameter(Mandatory = $true)][string]$VenvPython,
        [switch]$HardWhenFailed
    )

    $result = Invoke-SetupCommand -FilePath $VenvPython -Arguments @("-m", "pip", "check")
    if ($result.ExitCode -eq 0) {
        Add-SetupResult "OK" "pip check" $result.Output
        return $true
    }

    if ($HardWhenFailed) {
        Add-SetupResult "FAIL" "pip check" ("pip check failed: {0}" -f $result.Output) -Hard
    } else {
        Add-SetupResult "WARN" "pip check" ("pip check failed: {0}" -f $result.Output)
    }
    return $false
}

function Install-PythonDependencies {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$VenvPython,
        [Parameter(Mandatory = $true)][bool]$DependenciesMissing
    )

    Write-SetupSection "Python dependency install"
    $requirementsPath = Join-Path -Path $Root -ChildPath "requirements-deploy.txt"

    if (-not (Test-Path -LiteralPath $requirementsPath -PathType Leaf)) {
        Add-SetupResult "FAIL" "requirements-deploy.txt" "requirements-deploy.txt missing." -Hard
        return $false
    }

    if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
        if ($InstallPythonDeps) {
            Add-SetupResult "FAIL" "Python dependencies" "Cannot install dependencies: venv Python missing." -Hard
        } else {
            Add-SetupResult "SKIP" "Python dependencies" "venv Python missing; dependency install skipped."
        }
        return $false
    }

    if ($CheckOnly) {
        Add-SetupResult "SKIP" "Python dependencies" "CheckOnly: dependency install skipped."
        return $false
    }

    $shouldInstall = $false
    if ($InstallPythonDeps) {
        if ($NonInteractive -or $Force) {
            $shouldInstall = $true
        } else {
            $shouldInstall = Confirm-SetupAction -Question "Установить Python dependencies из requirements-deploy.txt?"
        }
    } elseif ($DependenciesMissing -and -not $NonInteractive) {
        $shouldInstall = Confirm-SetupAction -Question "В venv отсутствуют Python dependencies. Установить requirements-deploy.txt?"
    } elseif ($DependenciesMissing -and $NonInteractive) {
        Add-SetupResult "SKIP" "Python dependencies" "NonInteractive: dependencies missing, -InstallPythonDeps не передан."
    } else {
        Add-SetupResult "OK" "Python dependencies" "Required imports already available; install skipped."
    }

    if (-not $shouldInstall) {
        if ($InstallPythonDeps) {
            Add-SetupResult "SKIP" "Python dependencies" "Dependency install was requested but not confirmed."
        }
        return $false
    }

    Add-SetupResult "OK" "pip upgrade" "Upgrading pip setuptools wheel inside venv."
    $upgrade = Invoke-SetupCommand -FilePath $VenvPython -Arguments @("-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel") -WorkingDirectory $Root
    if ($upgrade.ExitCode -ne 0) {
        Add-SetupResult "FAIL" "pip upgrade" ("pip/setuptools/wheel upgrade failed: {0}" -f $upgrade.Output) -Hard
        return $false
    }

    Add-SetupResult "OK" "requirements-deploy.txt" "Installing deployment requirements inside venv."
    $install = Invoke-SetupCommand -FilePath $VenvPython -Arguments @("-m", "pip", "install", "-r", $requirementsPath) -WorkingDirectory $Root
    if ($install.ExitCode -ne 0) {
        Add-SetupResult "FAIL" "requirements-deploy.txt" ("Dependency install failed: {0}" -f $install.Output) -Hard
        return $false
    }

    $null = Test-PipCheck -VenvPython $VenvPython -HardWhenFailed
    return $true
}

function Test-DockerDependency {
    Write-SetupSection "Docker"

    if ($SkipExternalChecks) {
        Add-SetupResult "SKIP" "Docker" "-SkipExternalChecks passed."
        return
    }

    $docker = Get-Command -Name "docker" -ErrorAction SilentlyContinue
    if ($null -eq $docker) {
        Add-SetupResult "WARN" "Docker" "docker CLI не найден. Установите Docker Desktop вручную: winget install -e --id Docker.DockerDesktop"
        return
    }

    $version = Invoke-SetupCommand -FilePath "docker" -Arguments @("--version")
    if ($version.ExitCode -eq 0) {
        Add-SetupResult "OK" "docker --version" $version.Output
    } else {
        Add-SetupResult "WARN" "docker --version" $version.Output
    }

    $compose = Invoke-SetupCommand -FilePath "docker" -Arguments @("compose", "version")
    if ($compose.ExitCode -eq 0) {
        Add-SetupResult "OK" "docker compose" $compose.Output
    } else {
        Add-SetupResult "WARN" "docker compose" ("docker compose недоступен: {0}" -f $compose.Output)
    }

    $info = Invoke-SetupCommand -FilePath "docker" -Arguments @("info", "--format", "{{.ServerVersion}}")
    if ($info.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($info.Output)) {
        $script:DockerDaemonAvailable = $true
        Add-SetupResult "OK" "Docker daemon" ("Docker daemon reachable. Server version: {0}" -f $info.Output)
    } else {
        $script:DockerDaemonAvailable = $false
        Add-SetupResult "WARN" "Docker daemon" "Docker Desktop не запущен или Docker daemon недоступен. Откройте Docker Desktop вручную, дождитесь Running и повторите setup/start."
    }
}

function Test-DockerComposeFile {
    param([Parameter(Mandatory = $true)][string]$Root)

    Write-SetupSection "docker-compose.yml"
    $composePath = Join-Path -Path $Root -ChildPath "docker-compose.yml"
    if (-not (Test-Path -LiteralPath $composePath -PathType Leaf)) {
        Add-SetupResult "FAIL" "docker-compose.yml" "Missing docker-compose.yml." -Hard
        return
    }

    try {
        $text = Get-Content -LiteralPath $composePath -Raw -Encoding UTF8
        if ($text -match '(?im)^\s+neo4j\s*:' -or $text -match '(?im)^\s*neo4j\s*:') {
            Add-SetupResult "OK" "Neo4j service" "docker-compose.yml references Neo4j service."
        } else {
            Add-SetupResult "WARN" "Neo4j service" "docker-compose.yml does not clearly reference a Neo4j service."
        }

        if ($text -match '(?i)image\s*:\s*neo4j') {
            Add-SetupResult "OK" "Neo4j image" "docker-compose.yml references a Neo4j image."
        } else {
            Add-SetupResult "WARN" "Neo4j image" "Neo4j image reference was not detected."
        }

        if ($text -match '(?i)NEO4J_AUTH') {
            Add-SetupResult "OK" "Neo4j auth config" "NEO4J_AUTH entry found; value redacted and not printed."
        } else {
            Add-SetupResult "WARN" "Neo4j auth config" "NEO4J_AUTH entry not detected."
        }
    } catch {
        Add-SetupResult "WARN" "docker-compose.yml" ("Could not inspect docker-compose.yml: {0}" -f $_.Exception.Message)
    }
}

function Test-OllamaModel {
    param([Parameter(Mandatory = $true)][object]$Tags)

    $modelNames = @()
    if ($null -ne $Tags -and $Tags.PSObject.Properties.Name -contains "models") {
        foreach ($model in @($Tags.models)) {
            $name = Get-ObjectPropertyText -Object $model -Name "name"
            if ([string]::IsNullOrWhiteSpace($name)) {
                $name = Get-ObjectPropertyText -Object $model -Name "model"
            }
            if (-not [string]::IsNullOrWhiteSpace($name)) {
                $modelNames += $name
            }
        }
    }

    if ($modelNames -contains $script:OllamaModel) {
        Add-SetupResult "OK" "Ollama model" ("Required model present: {0}" -f $script:OllamaModel)
        return $true
    }

    Add-SetupResult "WARN" "Ollama model" ("Required model missing or not listed: {0}" -f $script:OllamaModel)
    Write-SetupLog -Level "WARN" -Message ("Install command: ollama pull {0}" -f $script:OllamaModel)
    return $false
}

function Invoke-OllamaModelPull {
    if (-not $PullOllamaModel) {
        Add-SetupResult "SKIP" "Ollama model pull" "-PullOllamaModel not passed."
        return
    }

    if ($CheckOnly) {
        Add-SetupResult "SKIP" "Ollama model pull" "CheckOnly: model pull skipped."
        return
    }

    if ($NonInteractive -and -not $Force) {
        Add-SetupResult "SKIP" "Ollama model pull" "NonInteractive requires -Force together with -PullOllamaModel."
        return
    }

    $ollama = Get-Command -Name "ollama" -ErrorAction SilentlyContinue
    if ($null -eq $ollama) {
        Add-SetupResult "WARN" "Ollama model pull" "ollama command not found; model pull skipped."
        return
    }

    $allowed = $false
    if ($Force -or $NonInteractive) {
        $allowed = $true
    } else {
        $allowed = Confirm-SetupAction -Question ("Pull Ollama model {0}?" -f $script:OllamaModel)
    }

    if (-not $allowed) {
        Add-SetupResult "SKIP" "Ollama model pull" "Model pull was not confirmed."
        return
    }

    Add-SetupResult "OK" "Ollama model pull" ("Running: ollama pull {0}" -f $script:OllamaModel)
    $pull = Invoke-SetupCommand -FilePath "ollama" -Arguments @("pull", $script:OllamaModel)
    if ($pull.ExitCode -eq 0) {
        Add-SetupResult "OK" "Ollama model pull" "Model pull completed."
    } else {
        Add-SetupResult "WARN" "Ollama model pull" ("Model pull failed: {0}" -f $pull.Output)
    }
}

function Test-OllamaDependency {
    Write-SetupSection "Ollama"

    if ($SkipExternalChecks) {
        Add-SetupResult "SKIP" "Ollama" "-SkipExternalChecks passed."
        return
    }

    $ollama = Get-Command -Name "ollama" -ErrorAction SilentlyContinue
    if ($null -eq $ollama) {
        Add-SetupResult "WARN" "ollama command" "ollama command не найден. Установите Ollama вручную."
        Write-SetupLog -Level "WARN" -Message "Official Ollama Windows download: https://ollama.com/download/windows"
        return
    }

    $version = Invoke-SetupCommand -FilePath "ollama" -Arguments @("--version")
    if ($version.ExitCode -eq 0) {
        Add-SetupResult "OK" "ollama --version" $version.Output
    } else {
        Add-SetupResult "WARN" "ollama --version" $version.Output
    }

    $tags = $null
    try {
        $tags = Invoke-RestMethod -Uri "http://127.0.0.1:11434/api/tags" -Method Get -TimeoutSec 3 -ErrorAction Stop
        Add-SetupResult "OK" "Ollama API" "Ollama API available at http://127.0.0.1:11434/api/tags."
        $modelPresent = Test-OllamaModel -Tags $tags
        if (-not $modelPresent) {
            Invoke-OllamaModelPull
        } else {
            Add-SetupResult "SKIP" "Ollama model pull" "Required model already present."
        }
    } catch {
        Add-SetupResult "WARN" "Ollama API" "Ollama API недоступен. start_atlas_all.ps1 может запустить Ollama позже, если команда ollama доступна."
        Write-SetupLog -Level "WARN" -Message ("Required model command: ollama pull {0}" -f $script:OllamaModel)
        Invoke-OllamaModelPull
    }
}

function Test-WiresharkNpcap {
    Write-SetupSection "Wireshark / Npcap"

    if ($SkipExternalChecks) {
        Add-SetupResult "SKIP" "Wireshark/Npcap" "-SkipExternalChecks passed."
        return
    }

    $dumpcap = Resolve-Executable -EnvVarName "ATLAS_DUMPCAP_PATH" -CommandName "dumpcap" -CandidatePaths @(
        "C:\Program Files\Wireshark\dumpcap.exe",
        "C:\Program Files (x86)\Wireshark\dumpcap.exe"
    )

    if ($null -eq $dumpcap) {
        Add-SetupResult "WARN" "dumpcap" "dumpcap not found. Live capture will not be ready. Install: winget install -e --id WiresharkFoundation.Wireshark"
    } else {
        Add-SetupResult "OK" "dumpcap" ("Found via {0}: {1}" -f $dumpcap.Source, $dumpcap.Path)
        $interfaces = Invoke-SetupCommand -FilePath $dumpcap.Path -Arguments @("-D")
        if ($interfaces.ExitCode -eq 0) {
            $lines = @($interfaces.Output -split "(`r`n|`n|`r)" | Where-Object { $_ -match '^\s*\d+\.' })
            Add-SetupResult "OK" "dumpcap -D" ("No-capture interface check succeeded. Interfaces detected: {0}" -f $lines.Count)
        } else {
            Add-SetupResult "WARN" "dumpcap -D" ("dumpcap exists, but interface listing failed. Likely Npcap/permission issue. Output: {0}" -f $interfaces.Output)
        }
    }

    $tshark = Resolve-Executable -EnvVarName "TSHARK_PATH" -CommandName "tshark" -CandidatePaths @(
        "C:\Program Files\Wireshark\tshark.exe",
        "C:\Program Files (x86)\Wireshark\tshark.exe"
    )

    if ($null -eq $tshark) {
        Add-SetupResult "WARN" "tshark" "tshark not found. PCAP parsing may fail. Install: winget install -e --id WiresharkFoundation.Wireshark"
    } else {
        Add-SetupResult "OK" "tshark" ("Found via {0}: {1}" -f $tshark.Source, $tshark.Path)
        $version = Invoke-SetupCommand -FilePath $tshark.Path -Arguments @("--version")
        if ($version.ExitCode -eq 0) {
            $firstLine = @($version.Output -split "(`r`n|`n|`r)" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1)
            Add-SetupResult "OK" "tshark --version" ([string]$firstLine)
        } else {
            Add-SetupResult "WARN" "tshark --version" $version.Output
        }
    }

    $npcap = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
    if ($null -ne $npcap) {
        Add-SetupResult "OK" "Npcap service" ("Npcap service status: {0}" -f $npcap.Status)
    } else {
        Add-SetupResult "WARN" "Npcap service" "Npcap service not detected by Get-Service. If dumpcap -D failed, reinstall Wireshark/Npcap."
    }
}

function Test-Neo4jReadiness {
    Write-SetupSection "Neo4j readiness"

    if ($SkipExternalChecks) {
        Add-SetupResult "SKIP" "Neo4j readiness" "-SkipExternalChecks passed."
        return
    }

    if (-not $script:DockerDaemonAvailable) {
        Add-SetupResult "SKIP" "Neo4j readiness" "Docker daemon is not reachable; setup will not start Docker Desktop or docker compose."
        return
    }

    $browser = Test-TcpPort -HostName "127.0.0.1" -Port 7474
    $bolt = Test-TcpPort -HostName "127.0.0.1" -Port 7687
    if ($browser -and $bolt) {
        Add-SetupResult "OK" "Neo4j ports" "Neo4j ports 7474 and 7687 are reachable. Graph seed remains start_atlas_all.ps1 responsibility."
    } else {
        Add-SetupResult "SKIP" "Neo4j ports" "Neo4j ports are not both reachable. This is expected before start_atlas_all.ps1; setup will not run docker compose."
    }
}

function Write-NextSteps {
    Write-SetupSection "Next steps"
    Write-SetupLog -Message "После успешного setup запустите ATLAS-Gen через scripts/windows/start_atlas_all.ps1."
    Write-SetupLog -Message "Если Docker daemon недоступен: откройте Docker Desktop вручную, дождитесь Running и повторите setup/start."
    Write-SetupLog -Message ("Если Ollama model missing: ollama pull {0}" -f $script:OllamaModel)
    Write-SetupLog -Message "Do not run scripts/startup_check.py until backend is already running."

    Write-SetupSection "Shipping / security notes"
    $exclusions = @(
        "venv/",
        "tmp/",
        "runtime_data/live_state.sqlite3",
        "runtime_data/reviews.sqlite3",
        "runtime_data/live_capture/",
        "runtime_data/live_exports/",
        "runtime_data/frontend_state/",
        "runtime_data/launcher_logs/",
        "runtime_data/launcher_state/",
        "runtime_data/setup_logs/",
        ".env",
        "Telegram token/chat_id",
        "__pycache__/",
        "*.pyc",
        "data/NF-UQ-NIDS-v2.csv",
        "cleanup quarantine folders",
        "personal PCAP/evidence/logs"
    )
    foreach ($item in $exclusions) {
        Write-SetupLog -Level "WARN" -Message ("Do not ship: {0}" -f $item)
    }
}

function Write-SetupSummary {
    Write-SetupSection "Summary"

    $okCount = @($script:Results | Where-Object { $_.Status -eq "OK" }).Count
    $warnCount = @($script:Results | Where-Object { $_.Status -eq "WARN" }).Count
    $failCount = @($script:Results | Where-Object { $_.Status -eq "FAIL" }).Count
    $skipCount = @($script:Results | Where-Object { $_.Status -eq "SKIP" }).Count

    Write-SetupLog -Level "OK" -Message ("OK: {0}" -f $okCount)
    Write-SetupLog -Level "WARN" -Message ("WARN: {0}" -f $warnCount)
    Write-SetupLog -Level "ERROR" -Message ("FAIL: {0}" -f $failCount)
    Write-SetupLog -Level "SKIP" -Message ("SKIP: {0}" -f $skipCount)

    if ($script:HardBlocker) {
        Write-SetupLog -Level "ERROR" -Message "Overall status: NOT_READY_HARD_BLOCKER"
    } elseif ($warnCount -gt 0) {
        Write-SetupLog -Level "WARN" -Message "Overall status: READY_WITH_WARNINGS"
    } else {
        Write-SetupLog -Level "OK" -Message "Overall status: READY_FOR_START_SCRIPT"
    }
}

try {
    $resolvedRoot = Resolve-AtlasInstallRoot -Root $InstallRoot

    Write-Host "ATLAS-Gen Windows setup environment" -ForegroundColor White
    Write-Host ("InstallRoot: {0}" -f $resolvedRoot) -ForegroundColor Gray
    if ($CheckOnly) {
        Write-Host "Mode: CheckOnly audit; setup will not create venv, install packages, pull Ollama model, or create runtime dirs." -ForegroundColor Gray
    }

    Set-AtlasEnvironment -Root $resolvedRoot
    Test-WindowsCompatibility
    Test-PowerShellCompatibility
    Test-InstallRootPermissions -Root $resolvedRoot

    $projectOk = Test-ProjectFiles -Root $resolvedRoot
    if (-not $projectOk) {
        Write-NextSteps
        Write-SetupSummary
        exit 1
    }

    Initialize-RuntimeDirs -Root $resolvedRoot
    Test-MLArtifacts -Root $resolvedRoot
    Test-DemoSamples -Root $resolvedRoot
    Test-DemoCsvSamples -Root $resolvedRoot
    Test-StartStopScripts -Root $resolvedRoot

    $pythonInfo = Test-Python312
    $venvState = Initialize-Venv -Root $resolvedRoot -PythonInfo $pythonInfo
    $importState = Test-PythonPackageImports -VenvPython ([string]$venvState.Python)
    $depsInstalled = Install-PythonDependencies -Root $resolvedRoot -VenvPython ([string]$venvState.Python) -DependenciesMissing:((-not $importState.Ok))
    if ($depsInstalled) {
        $importState = Test-PythonPackageImports -VenvPython ([string]$venvState.Python)
    }

    Test-DockerComposeFile -Root $resolvedRoot
    Test-DockerDependency
    Test-OllamaDependency
    Test-WiresharkNpcap
    Test-Neo4jReadiness

    Write-NextSteps
    Write-SetupSummary

    if ($script:HardBlocker) {
        exit 1
    }
    exit 0
} catch {
    Add-SetupResult "FAIL" "setup_atlas_env.ps1" $_.Exception.Message -Hard
    Write-NextSteps
    Write-SetupSummary
    exit 1
}

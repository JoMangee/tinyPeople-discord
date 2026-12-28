param(
    [string]$KeyPath = "",
    [string]$HostName = "",
    [string]$HostUser = "",
    [int]$Port = 0,
    [string]$RepoRoot = "",
    [string]$RemoteName = "",
    [string]$RemoteUrl = "",
    [string]$RemoteRef = "",
    [bool]$PersistLocalGitConfig = $true,
    [switch]$Push
)

$ErrorActionPreference = "Stop"

# Environment discovery
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sshAgentService = Get-Service -Name ssh-agent -ErrorAction SilentlyContinue
$sshAgentRunning = $sshAgentService -and $sshAgentService.Status -eq 'Running'
if (-not $isAdmin -and -not $sshAgentRunning) {
    Write-Host "INFO: Non-admin session, ssh-agent not running. Using SSH_ASKPASS dialog for passphrase."
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptRepoRoot = (Resolve-Path (Join-Path $scriptDir "..\..")).Path
$repoRoot = if ($RepoRoot) { (Resolve-Path -LiteralPath $RepoRoot).Path } else { $scriptRepoRoot }
$localEnvFile = Join-Path $scriptRepoRoot "ops/.env"

if (-not $RemoteName) { $RemoteName = "cpanel-tinyPeople" }
if (-not $RemoteRef) { $RemoteRef = "master" }

function Get-LocalEnvMap {
    param([string]$Path)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Path)) {
        return $map
    }

    foreach ($line in (Get-Content -LiteralPath $Path)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) {
            continue
        }
        $parts = $trimmed -split "=", 2
        if ($parts.Count -ne 2) {
            continue
        }
        $name = $parts[0].Trim()
        $value = $parts[1].Trim()
        if ($name) {
            $map[$name] = $value
        }
    }
    return $map
}

function Pick-Setting {
    param(
        [string]$Explicit,
        [string]$FromFile,
        [string]$FromEnv,
        [string]$Fallback = ""
    )
    if ($Explicit) { return $Explicit }
    if ($FromFile) { return $FromFile }
    if ($FromEnv) { return $FromEnv }
    return $Fallback
}

function Pick-IntSetting {
    param(
        [int]$Explicit,
        [string]$FromFile,
        [string]$FromEnv,
        [int]$Fallback
    )
    if ($Explicit -gt 0) { return $Explicit }
    foreach ($candidate in @($FromFile, $FromEnv)) {
        if ($candidate -and ($candidate -as [int])) {
            $value = [int]$candidate
            if ($value -gt 0) {
                return $value
            }
        }
    }
    return $Fallback
}

$localEnv = Get-LocalEnvMap -Path $localEnvFile

$KeyPath = Pick-Setting -Explicit $KeyPath -FromFile $localEnv["TP_SSH_KEY_PATH"] -FromEnv $env:TP_SSH_KEY_PATH
$HostName = Pick-Setting -Explicit $HostName -FromFile $localEnv["TP_SSH_HOST"] -FromEnv $env:TP_SSH_HOST -Fallback "example.com"
$HostUser = Pick-Setting -Explicit $HostUser -FromFile $localEnv["TP_SSH_USER"] -FromEnv $env:TP_SSH_USER -Fallback "user"
$Port = Pick-IntSetting -Explicit $Port -FromFile $localEnv["TP_SSH_PORT"] -FromEnv $env:TP_SSH_PORT -Fallback 22

if (-not $KeyPath) {
    throw "SSH key path not set. Provide -KeyPath, set TP_SSH_KEY_PATH env var, or add TP_SSH_KEY_PATH to ops/.env (ignored by git)."
}

$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } elseif ($HOME) { $HOME } else { throw "Unable to resolve home directory." }
$sshDir = Join-Path $homeDir ".ssh"
$knownHosts = Join-Path $sshDir "known_hosts"

function Test-PathAccessible {
    param([string]$Path)
    try {
        $null = Test-Path -LiteralPath $Path -ErrorAction Stop
        return $true
    }
    catch {
        return $false
    }
}

function Ensure-File {
    param([string]$Path)
    if (-not (Test-PathAccessible $Path)) {
        New-Item -ItemType File -Path $Path -Force | Out-Null
    }
}

try {
    if (-not (Test-PathAccessible $sshDir)) {
        New-Item -ItemType Directory -Path $sshDir -Force | Out-Null
    }
    Ensure-File -Path $knownHosts
}
catch {
    $knownHosts = Join-Path $repoRoot ".git\known_hosts"
    Ensure-File -Path $knownHosts
}

$resolvedKeyPath = (Resolve-Path -LiteralPath $KeyPath).Path
$normalizedKeyPath = $resolvedKeyPath -replace "\\", "/"
$normalizedKnownHosts = $knownHosts -replace "\\", "/"
$askPassPath = (Join-Path $scriptDir "ssh-askpass.bat") -replace "\\", "/"
$env:TP_SSH_KEY_PATH = $normalizedKeyPath
$env:TP_SSH_HOST = $HostName
$env:TP_SSH_USER = $HostUser
$env:TP_SSH_PORT = [string]$Port
$env:GIT_TERMINAL_PROMPT = "1"
$env:SSH_ASKPASS = $askPassPath
$env:SSH_ASKPASS_REQUIRE = "force"
$env:GIT_SSH_COMMAND = "ssh -p $Port -o BatchMode=no -o PreferredAuthentications=publickey -o PubkeyAuthentication=yes -o NumberOfPasswordPrompts=1 -o UserKnownHostsFile=$normalizedKnownHosts -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes -i $normalizedKeyPath"

if ($PersistLocalGitConfig) {
    git -C $repoRoot config --local core.sshCommand "ssh -p $Port -o BatchMode=no -o UserKnownHostsFile=$normalizedKnownHosts -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes -i $normalizedKeyPath"
}

Write-Host "Repo root: $repoRoot"
Write-Host "Key path:  $normalizedKeyPath"
Write-Host "KnownHosts: $normalizedKnownHosts"
Write-Host "Host target: $HostUser@$HostName"
Write-Host "SSH port: $Port"
Write-Host "SSH_ASKPASS: $askPassPath"
Write-Host "GIT_SSH_COMMAND set for this shell session."
if ($PersistLocalGitConfig) {
    Write-Host "git core.sshCommand saved in local repo config."
}
Write-Host ""

function Invoke-SafeCpanelPush {
    param(
        [string]$RepoRoot,
        [string]$RemoteName,
        [string]$RemoteRef,
        [string]$RemoteUrl
    )

    $deployOverlayFile = Join-Path $RepoRoot ".cpanel.yml.local"

    if ($RemoteUrl) {
        $configuredRemotes = @(git -C $RepoRoot remote)
        if ($configuredRemotes -contains $RemoteName) {
            $configuredUrl = (git -C $RepoRoot remote get-url $RemoteName | Out-String).Trim()
            if ($configuredUrl -ne $RemoteUrl) {
                throw "Remote '$RemoteName' already points to '$configuredUrl'; refusing to replace it with '$RemoteUrl'. Choose another -RemoteName or update it manually."
            }
        }
        else {
            git -C $RepoRoot remote add $RemoteName $RemoteUrl
            if ($LASTEXITCODE -ne 0) {
                throw "Could not add remote '$RemoteName' to '$RepoRoot'."
            }
        }
    }

    function Push-TargetRef {
        param([string]$PushRepoRoot)

        if (-not $RemoteUrl) {
            git -C $PushRepoRoot push --force-with-lease $RemoteName $RemoteRef
            if ($LASTEXITCODE -ne 0) { throw "Push to '$RemoteName' failed." }
            return
        }

        $destinationRef = if ($RemoteRef -match ":") { ($RemoteRef -split ":", 2)[1] } else { "refs/heads/$RemoteRef" }
        if (-not $destinationRef.StartsWith("refs/")) {
            $destinationRef = "refs/heads/$destinationRef"
        }
        $remoteRow = @(git -C $PushRepoRoot ls-remote $RemoteName $destinationRef)
        if ($LASTEXITCODE -ne 0) {
            throw "Could not inspect remote ref '$destinationRef' on '$RemoteName'."
        }

        if ($remoteRow.Count -gt 0) {
            $expectedSha = ($remoteRow[0] -split "\s+")[0]
            $lease = "--force-with-lease=${destinationRef}:$expectedSha"
            git -C $PushRepoRoot push $lease $RemoteName $RemoteRef
        }
        else {
            git -C $PushRepoRoot push $RemoteName $RemoteRef
        }
        if ($LASTEXITCODE -ne 0) { throw "Push to '$RemoteName' failed." }
    }

    if (-not (Test-Path -LiteralPath $deployOverlayFile)) {
        Write-Host "Local deploy override not found at .cpanel.yml.local; pushing selected ref."
        Push-TargetRef -PushRepoRoot $RepoRoot
        return
    }

    $worktreePath = Join-Path $RepoRoot ".git\cpanel-deploy-worktree"
    $worktreeBranch = "cpanel-deploy-local"
    $sourceShaRaw = git -C $RepoRoot rev-parse --short HEAD
    $sourceSha = (($sourceShaRaw | Out-String).Trim())
    $sourceSubjectRaw = git -C $RepoRoot log -1 --pretty=%s
    $sourceSubject = (($sourceSubjectRaw | Out-String).Trim())
    if (-not $sourceSha) {
        $sourceSha = "unknown-sha"
    }
    if (-not $sourceSubject) {
        $sourceSubject = "unknown-subject"
    }
    if ($sourceSubject.Length -gt 90) {
        $sourceSubject = $sourceSubject.Substring(0, 90) + "..."
    }
    $overlayCommitMessage = "cPanel deploy overlay for ${sourceSha}: $sourceSubject"

    Write-Host "Using temporary worktree deploy branch with local .cpanel.yml.local overlay."
    git -C $RepoRoot worktree prune | Out-Null

    # Clean up leftovers from previous interrupted runs.
    try {
        git -C $RepoRoot worktree remove --force $worktreePath 2>$null | Out-Null
    }
    catch {
        # Best effort cleanup; continue and re-check branch usage below.
    }
    $worktreeListRaw = git -C $RepoRoot worktree list --porcelain
    $worktreeList = (($worktreeListRaw | Out-String).Trim())
    $existingBranchRaw = git -C $RepoRoot branch --list $worktreeBranch
    $existingBranch = (($existingBranchRaw | Out-String).Trim())
    if ($existingBranch -and ($worktreeList -notmatch [regex]::Escape("branch refs/heads/$worktreeBranch"))) {
        git -C $RepoRoot branch -D $worktreeBranch | Out-Null
    }

    git -C $RepoRoot worktree add -B $worktreeBranch $worktreePath HEAD | Out-Null
    try {
        Copy-Item -LiteralPath $deployOverlayFile -Destination (Join-Path $worktreePath ".cpanel.yml") -Force
        git -C $worktreePath add .cpanel.yml

        $pendingRaw = git -C $worktreePath status --porcelain -- .cpanel.yml
        $pending = (($pendingRaw | Out-String).Trim())
        if ($pending) {
            Write-Host "Overlay commit message: $overlayCommitMessage"
            git -C $worktreePath commit -m $overlayCommitMessage | Out-Null
        }

        Write-Host "Pushing selected ref $RemoteRef to $RemoteName."
        Push-TargetRef -PushRepoRoot $worktreePath
    }
    finally {
        git -C $RepoRoot worktree remove --force $worktreePath | Out-Null
        $branchStillExistsRaw = git -C $RepoRoot branch --list $worktreeBranch
        $branchStillExists = (($branchStillExistsRaw | Out-String).Trim())
        if ($branchStillExists) {
            git -C $RepoRoot branch -D $worktreeBranch | Out-Null
        }
    }
}

if ($Push) {
    Invoke-SafeCpanelPush -RepoRoot $repoRoot -RemoteName $RemoteName -RemoteRef $RemoteRef -RemoteUrl $RemoteUrl
} else {
    Write-Host "A GUI passphrase dialog will appear when git connects. Run:"
    Write-Host "  .\ops\scripts\Use-TinyPeopleRepoEnv.ps1 -Push"
    Write-Host ""
    Write-Host "-Push uses a temporary local worktree branch and overlays .cpanel.yml.local"
    Write-Host "only for the cPanel push, so tracked master stays GitHub-safe."
}

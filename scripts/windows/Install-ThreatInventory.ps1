#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [string] $WorkerPublishPath,

    [Parameter(Mandatory, ParameterSetName = 'Install')]
    [string] $CliPublishPath,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch] $Uninstall
)

$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This installer requires Windows.'
}

$serviceName = 'ThreatInventory'
$account = "NT SERVICE\$serviceName"
$installRoot = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $serviceName
$storageRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $serviceName
$workerRoot = Join-Path $installRoot 'Worker'
$cliRoot = Join-Path $installRoot 'Cli'
$dataRoot = Join-Path $storageRoot 'Data'
$secretsRoot = Join-Path $storageRoot 'Secrets'
$logRoot = Join-Path $storageRoot 'Logs'
$workerExe = Join-Path $workerRoot 'ThreatInventory.Worker.exe'
$imagePath = '"' + $workerExe + '"'
$configPath = Join-Path $workerRoot 'appsettings.json'
$installMarker = Join-Path $installRoot '.threatinventory-install'
$accountVariable = 'ThreatInventory__ServiceAccount'
$administrators = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$scExe = Join-Path ([Environment]::SystemDirectory) 'sc.exe'

function Invoke-ServiceControl {
    param([string[]] $Arguments)
    $output = & $scExe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments[0]) failed ($LASTEXITCODE): $output"
    }
}

function Assert-PlainItem {
    param([System.IO.FileSystemInfo] $Item)
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to use a reparse point: $($Item.FullName)"
    }
}

function Get-PrivateAcl {
    param(
        [bool] $Directory,
        [Security.AccessControl.FileSystemRights] $ServiceRights
    )
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
           else { [Security.AccessControl.FileSecurity]::new() }
    $inherit = if ($Directory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($administrators)
    foreach ($identity in $administrators, $system, $serviceSid) {
        $rights = if ($identity -eq $serviceSid) { $ServiceRights } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $identity, $rights, $inherit, 'None', 'Allow'))
    }
    return $acl
}

function Assert-TrustedItem {
    param([IO.FileSystemInfo] $Item)
    Assert-PlainItem $Item
    $acl = Get-Acl -LiteralPath $Item.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    $trusted = @($administrators, $system, $serviceSid)
    if ($owner -notin $trusted) {
        throw "Refusing to use a path with an unexpected owner: $($Item.FullName)"
    }
    $unsafe = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -notin $trusted -and $_.AccessControlType -eq 'Allow' })
    if ($unsafe.Count -ne 0) {
        throw "Refusing to use a path with unexpected access grants: $($Item.FullName)"
    }
}

function Initialize-PrivateDirectory {
    param(
        [string] $Path,
        [Security.AccessControl.FileSystemRights] $ServiceRights
    )
    $directory = [IO.DirectoryInfo]::new($Path)
    $acl = Get-PrivateAcl -Directory $true -ServiceRights $ServiceRights
    if (-not $directory.Exists) {
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $directory.Create($acl)
        } else {
            [IO.FileSystemAclExtensions]::Create($directory, $acl)
        }
        $directory.Refresh()
    }
    Assert-TrustedItem $directory
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-PublishItem {
    param([IO.DirectoryInfo] $Directory, [switch] $RequireTrustedItems)
    Assert-PlainItem $Directory
    foreach ($item in Get-ChildItem -LiteralPath $Directory.FullName -Force) {
        if ($RequireTrustedItems) { Assert-TrustedItem $item } else { Assert-PlainItem $item }
        $item
        if ($item.PSIsContainer) { Get-PublishItem $item -RequireTrustedItems:$RequireTrustedItems }
    }
}

function Copy-PublishItem {
    param([string] $Source, [string] $Destination, [IO.FileSystemInfo[]] $Items)
    foreach ($item in $Items) {
        $target = Join-Path $Destination ($item.FullName.Substring($Source.Length).TrimStart('\'))
        if ($item.PSIsContainer) {
            Initialize-PrivateDirectory -Path $target -ServiceRights ReadAndExecute
        } else {
            if (Test-Path -LiteralPath $target) {
                $existingFile = Get-Item -LiteralPath $target -Force
                Assert-PlainItem $existingFile
                if ($existingFile.PSIsContainer) {
                    throw "Expected a file at $target."
                }
            }
            Copy-Item -LiteralPath $item.FullName -Destination $target -Force
            Set-Acl -LiteralPath $target -AclObject (Get-PrivateAcl -Directory $false -ServiceRights ReadAndExecute)
        }
    }
}

function Stop-InstalledService {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
    param([string] $Name)
    if (-not $PSCmdlet.ShouldProcess($Name, 'Stop Windows service')) { return }
    $controller = Get-Service -Name $Name
    try {
        if ($controller.Status -ne 'Stopped') {
            Stop-Service -InputObject $controller
            $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
    } finally {
        $controller.Dispose()
    }
}

function Get-InstallerConfiguration {
    param([string] $Path)
    $config = [pscustomobject]@{}
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        Assert-PlainItem $item
        if ($item.PSIsContainer) { throw 'Expected a Windows service settings file.' }
        $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
        $stringPattern = '"(?:\\.|[^"\\])*"'
        $pattern = $stringPattern + '|//[^\r\n]*|/\*[\s\S]*?\*/'
        $json = [regex]::Replace($json, $pattern, {
            param($match)
            if ($match.Value.StartsWith('/')) { ' ' } else { $match.Value }
        })
        $json = [regex]::Replace($json, $stringPattern + '|,(?=[ \t\r\n]*[\]}])', {
            param($match)
            if ($match.Value -ne ',') { $match.Value }
        })
        if (-not $json.TrimStart().StartsWith('{')) {
            throw 'Windows service settings must contain a JSON object.'
        }
        $config = ConvertFrom-Json -InputObject $json
    }
    if ($null -eq $config.ThreatInventory) {
        $config | Add-Member -NotePropertyName ThreatInventory -NotePropertyValue ([pscustomobject]@{}) -Force
    } elseif ($config.ThreatInventory -isnot [pscustomobject]) {
        throw 'The ThreatInventory settings section must be a JSON object.'
    }
    return $config
}

$existing = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
if ($existing -and $existing.PathName -ine $imagePath) {
    throw "Refusing to modify an existing $serviceName service with an unexpected executable path."
}

if ($Uninstall) {
    if (-not $PSCmdlet.ShouldProcess($serviceName, 'Uninstall Windows service and remove published files')) { return }
    $removeInstallRoot = $false
    if (Test-Path -LiteralPath $installRoot) {
        try {
            $serviceSid = [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier])
            $directory = Get-Item -LiteralPath $installRoot -Force
            Assert-TrustedItem $directory
            if (-not (Test-Path -LiteralPath $installMarker -PathType Leaf)) {
                throw 'The installer ownership marker is missing.'
            }
            Get-PublishItem $directory -RequireTrustedItems | Out-Null
            $removeInstallRoot = $true
        } catch {
            Write-Warning "Leaving $installRoot in place because installer ownership could not be verified: $_"
        }
    }
    if ($existing) {
        Stop-InstalledService -Name $serviceName -Confirm:$false
        Invoke-ServiceControl -Arguments @('delete', $serviceName)
    }
    if ($removeInstallRoot) {
        Remove-Item -LiteralPath $installRoot -Recurse -Force
    }
    if ([Environment]::GetEnvironmentVariable($accountVariable, 'Machine') -eq $account) {
        [Environment]::SetEnvironmentVariable($accountVariable, $null, 'Machine')
    }
    if ([Environment]::GetEnvironmentVariable($accountVariable, 'Process') -eq $account) {
        [Environment]::SetEnvironmentVariable($accountVariable, $null, 'Process')
    }
    Write-Output "Uninstall finished. Private data remains at $storageRoot."
    return
}

$workerSource = Get-Item -LiteralPath $WorkerPublishPath -Force
$cliSource = Get-Item -LiteralPath $CliPublishPath -Force
foreach ($source in $workerSource, $cliSource) {
    if (-not $source.PSIsContainer -or
        ($source.FullName.TrimEnd('\') + '\').StartsWith($installRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Supply external publish directories, not the installation directory.'
    }
}
$workerItems = @(Get-PublishItem $workerSource | Where-Object { $_.Name -notlike 'appsettings*.json' })
$cliItems = @(Get-PublishItem $cliSource)
if (-not ($workerItems | Where-Object { $_.FullName -eq (Join-Path $workerSource.FullName 'ThreatInventory.Worker.exe') }) -or
    -not ($cliItems | Where-Object { $_.FullName -eq (Join-Path $cliSource.FullName 'threatinv.exe') })) {
    throw 'Publish both Windows executables before running this installer.'
}

$config = Get-InstallerConfiguration -Path $configPath
$config.ThreatInventory | Add-Member -NotePropertyName DataDirectory -NotePropertyValue $dataRoot -Force
if ($null -eq $config.ThreatInventory.StatePath) {
    $config.ThreatInventory | Add-Member -NotePropertyName StatePath -NotePropertyValue (Join-Path $dataRoot 'state.json') -Force
}
if ($null -eq $config.ThreatInventory.SecretsPath) {
    $config.ThreatInventory | Add-Member -NotePropertyName SecretsPath -NotePropertyValue (Join-Path $secretsRoot 'secrets.dat') -Force
}
$config.ThreatInventory | Add-Member -NotePropertyName ServiceAccount -NotePropertyValue $account -Force
$configJson = ConvertTo-Json -InputObject $config -Depth 100 -WarningAction Stop

if (-not $PSCmdlet.ShouldProcess($serviceName, 'Install or refresh the Windows service')) { return }
$restoreService = $existing -and $existing.Started
try {
    if ($existing) {
        Stop-InstalledService -Name $serviceName -Confirm:$false
    } else {
        # Register first so Windows can resolve the virtual account SID, but do not start it yet.
        New-Service -Name $serviceName -BinaryPathName $imagePath -StartupType Disabled | Out-Null
    }
    $serviceSid = [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier])

    $newInstallRoot = -not (Test-Path -LiteralPath $installRoot)
    Initialize-PrivateDirectory -Path $installRoot -ServiceRights ReadAndExecute
    if ($newInstallRoot) {
        New-Item -Path $installMarker -ItemType File | Out-Null
        Set-Acl -LiteralPath $installMarker -AclObject (Get-PrivateAcl -Directory $false -ServiceRights ReadAndExecute)
    }
    Initialize-PrivateDirectory -Path $workerRoot -ServiceRights ReadAndExecute
    Initialize-PrivateDirectory -Path $cliRoot -ServiceRights ReadAndExecute
    Initialize-PrivateDirectory -Path $storageRoot -ServiceRights ReadAndExecute
    # FilePermissionEnforcer renews the state and secrets ACLs at runtime.
    Initialize-PrivateDirectory -Path $dataRoot -ServiceRights 'Modify, ChangePermissions'
    Initialize-PrivateDirectory -Path $secretsRoot -ServiceRights 'Modify, ChangePermissions'
    Initialize-PrivateDirectory -Path $logRoot -ServiceRights Modify
    Copy-PublishItem -Source $workerSource.FullName.TrimEnd('\') -Destination $workerRoot -Items $workerItems
    Copy-PublishItem -Source $cliSource.FullName.TrimEnd('\') -Destination $cliRoot -Items $cliItems

    $stagedConfig = Join-Path $workerRoot ('.appsettings-' + [guid]::NewGuid() + '.tmp')
    try {
        [IO.File]::WriteAllText($stagedConfig, $configJson, [Text.UTF8Encoding]::new($false))
        Set-Acl -LiteralPath $stagedConfig -AclObject (Get-PrivateAcl -Directory $false -ServiceRights ReadAndExecute)
        if (Test-Path -LiteralPath $configPath) {
            Set-Acl -LiteralPath $configPath -AclObject (Get-PrivateAcl -Directory $false -ServiceRights ReadAndExecute)
            [IO.File]::Replace($stagedConfig, $configPath, [NullString]::Value)
        } else {
            [IO.File]::Move($stagedConfig, $configPath)
        }
    } finally {
        if (Test-Path -LiteralPath $stagedConfig) {
            Remove-Item -LiteralPath $stagedConfig -Force
        }
    }

    if (-not [Diagnostics.EventLog]::SourceExists('ThreatInventory.Worker')) {
        [Diagnostics.EventLog]::CreateEventSource('ThreatInventory.Worker', 'Application')
    }
    Invoke-ServiceControl -Arguments @('config', $serviceName, 'obj=', $account, 'start=', 'auto')
    Invoke-ServiceControl -Arguments @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/60000/restart/120000/restart/300000')
    Invoke-ServiceControl -Arguments @('failureflag', $serviceName, '1')
    [Environment]::SetEnvironmentVariable($accountVariable, $account, 'Machine')
    [Environment]::SetEnvironmentVariable($accountVariable, $account, 'Process')
    Start-Service -Name $serviceName
} catch {
    if ($restoreService) {
        try {
            Start-Service -Name $serviceName
        } catch {
            Write-Warning "Could not restart $serviceName after the installation failed: $_"
        }
    }
    throw
}
Write-Output "Installed $serviceName. Run the elevated CLI at $(Join-Path $cliRoot 'threatinv.exe')."

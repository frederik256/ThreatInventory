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

function Assert-TrustedDirectory {
    param([IO.DirectoryInfo] $Directory)
    Assert-PlainItem $Directory
    $acl = Get-Acl -LiteralPath $Directory.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    $trusted = @($administrators, $system, $serviceSid)
    if ($owner -notin $trusted) {
        throw "Refusing to use a directory with an unexpected owner: $($Directory.FullName)"
    }
    $unsafe = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -notin $trusted -and $_.AccessControlType -eq 'Allow' })
    if ($unsafe.Count -ne 0) {
        throw "Refusing to use a directory with unexpected access grants: $($Directory.FullName)"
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
    Assert-TrustedDirectory $directory
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-PublishItem {
    param([IO.DirectoryInfo] $Directory)
    Assert-PlainItem $Directory
    foreach ($item in Get-ChildItem -LiteralPath $Directory.FullName -Force) {
        Assert-PlainItem $item
        $item
        if ($item.PSIsContainer) { Get-PublishItem $item }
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

$existing = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
if ($existing -and $existing.PathName -ine $imagePath) {
    throw "Refusing to modify an existing $serviceName service with an unexpected executable path."
}

if ($Uninstall) {
    if (-not $PSCmdlet.ShouldProcess($serviceName, 'Uninstall Windows service and remove published files')) { return }
    if ($existing) {
        Stop-InstalledService -Name $serviceName -Confirm:$false
        Invoke-ServiceControl -Arguments @('delete', $serviceName)
    }
    if (Test-Path -LiteralPath $installRoot) {
        $directory = Get-Item -LiteralPath $installRoot -Force
        Assert-PlainItem $directory
        Get-PublishItem $directory | Out-Null
        Remove-Item -LiteralPath $installRoot -Recurse -Force
    }
    if ([Environment]::GetEnvironmentVariable($accountVariable, 'Machine') -eq $account) {
        [Environment]::SetEnvironmentVariable($accountVariable, $null, 'Machine')
    }
    if ([Environment]::GetEnvironmentVariable($accountVariable, 'Process') -eq $account) {
        [Environment]::SetEnvironmentVariable($accountVariable, $null, 'Process')
    }
    Write-Output "Removed service and binaries. Private data remains at $storageRoot."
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

if (-not $PSCmdlet.ShouldProcess($serviceName, 'Install or refresh the Windows service')) { return }
if ($existing) {
    Stop-InstalledService -Name $serviceName -Confirm:$false
} else {
    # Register first so Windows can resolve the virtual account SID, but do not start it yet.
    New-Service -Name $serviceName -BinaryPathName $imagePath -StartupType Disabled | Out-Null
}
$serviceSid = [Security.Principal.NTAccount]::new($account).Translate([Security.Principal.SecurityIdentifier])

Initialize-PrivateDirectory -Path $installRoot -ServiceRights ReadAndExecute
Initialize-PrivateDirectory -Path $workerRoot -ServiceRights ReadAndExecute
Initialize-PrivateDirectory -Path $cliRoot -ServiceRights ReadAndExecute
Initialize-PrivateDirectory -Path $storageRoot -ServiceRights ReadAndExecute
# FilePermissionEnforcer renews the state and secrets ACLs at runtime.
Initialize-PrivateDirectory -Path $dataRoot -ServiceRights 'Modify, ChangePermissions'
Initialize-PrivateDirectory -Path $secretsRoot -ServiceRights 'Modify, ChangePermissions'
Initialize-PrivateDirectory -Path $logRoot -ServiceRights Modify
Copy-PublishItem -Source $workerSource.FullName.TrimEnd('\') -Destination $workerRoot -Items $workerItems
Copy-PublishItem -Source $cliSource.FullName.TrimEnd('\') -Destination $cliRoot -Items $cliItems

$config = if (Test-Path -LiteralPath $configPath) {
    Assert-PlainItem (Get-Item -LiteralPath $configPath -Force)
    Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
} else { [pscustomobject]@{} }
if ($null -eq $config.ThreatInventory) {
    $config | Add-Member -NotePropertyName ThreatInventory -NotePropertyValue ([pscustomobject]@{}) -Force
}
$config.ThreatInventory | Add-Member -NotePropertyName DataDirectory -NotePropertyValue $dataRoot -Force
if ($null -eq $config.ThreatInventory.StatePath) {
    $config.ThreatInventory | Add-Member -NotePropertyName StatePath -NotePropertyValue (Join-Path $dataRoot 'state.json') -Force
}
if ($null -eq $config.ThreatInventory.SecretsPath) {
    $config.ThreatInventory | Add-Member -NotePropertyName SecretsPath -NotePropertyValue (Join-Path $secretsRoot 'secrets.dat') -Force
}
$config.ThreatInventory | Add-Member -NotePropertyName ServiceAccount -NotePropertyValue $account -Force
$config | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $configPath -Encoding UTF8
Set-Acl -LiteralPath $configPath -AclObject (Get-PrivateAcl -Directory $false -ServiceRights ReadAndExecute)

if (-not [Diagnostics.EventLog]::SourceExists('ThreatInventory.Worker')) {
    [Diagnostics.EventLog]::CreateEventSource('ThreatInventory.Worker', 'Application')
}
Invoke-ServiceControl -Arguments @('config', $serviceName, 'obj=', $account, 'start=', 'auto')
Invoke-ServiceControl -Arguments @('failure', $serviceName, 'reset=', '86400', 'actions=', 'restart/60000/restart/120000/restart/300000')
Invoke-ServiceControl -Arguments @('failureflag', $serviceName, '1')
[Environment]::SetEnvironmentVariable($accountVariable, $account, 'Machine')
[Environment]::SetEnvironmentVariable($accountVariable, $account, 'Process')
Start-Service -Name $serviceName
Write-Output "Installed $serviceName. Run the elevated CLI at $(Join-Path $cliRoot 'threatinv.exe')."

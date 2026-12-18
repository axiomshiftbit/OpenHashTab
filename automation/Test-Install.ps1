[CmdletBinding()]
param(
    [ValidateSet('BeforeReboot', 'AfterReboot', 'All')][string]$Stage = 'All',
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64',
    [ValidateSet('Both', 'Machine', 'User')][string]$InstallScope = 'Both'
)
$ErrorActionPreference = 'Stop'
if ($env:OHT_DISPOSABLE_VM -notlike 'windows-11-*' -and
    -not ($env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted')) {
    throw 'Installer tests are restricted to disposable test machines.'
}
$root = Split-Path $PSScriptRoot
$version = (Get-Content "$root\VERSION" -Raw).Trim()
$installer = New-Object -ComObject WindowsInstaller.Installer
$logDirectory = Join-Path $root 'msi-logs'
$null = New-Item -ItemType Directory $logDirectory -Force
$clsid = '{23B5BDD4-7669-42B8-9CDC-BEEBC8A5BAA9}'
$classes = if ($InstallScope -eq 'Machine') { 'Registry::HKEY_LOCAL_MACHINE\Software\Classes' } else { 'Registry::HKEY_CURRENT_USER\Software\Classes' }
$installedFiles = @()
$registeredExtensions = @()
Add-Type -Path "$PSScriptRoot\TestListViewReader.cs"
function Assert-DisplayedHash([Diagnostics.Process]$Process) {
    $expected = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    for ($attempt = 0; $attempt -lt 100; ++$attempt) {
        if ($Process.HasExited) { throw 'Standalone exited before displaying its result.' }
        $rows = [TestListViewReader]::Read($Process.Id, $Process.MainWindowHandle)
        foreach ($row in $rows) {
            if ($row -eq "SHA-256`t$expected") {
                Write-Host 'PASS: the installed application displays the expected SHA-256 for abc.'
                return
            }
        }
        Start-Sleep -Milliseconds 100
    }
    Write-Host "Standalone window: $($Process.MainWindowTitle), handle $($Process.MainWindowHandle)"
    $rows | Write-Host
    throw 'The application hash list did not display the expected SHA-256 result.'
}
function Read-MsiProperty([string]$Path, [string]$Name) {
    $db = $installer.OpenDatabase($Path, 0)
    $view = $db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property``='$Name'")
    [void]$view.Execute()
    $record = $view.Fetch()
    if (-not $record) { throw "Missing MSI property: $Name" }
    [string]$value = $record.StringData(1)
    [void]$view.Close()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
    return $value
}
function Run-Msi([string]$Arguments, [string]$Name, [int[]]$Expected = @(0, 3010), [string]$Reason) {
    $log = Join-Path $logDirectory "$Name.log"
    $process = Start-Process msiexec.exe -ArgumentList "$Arguments /qn /norestart /l*v `"$log`"" -PassThru
    if (-not $process.WaitForExit(180000)) { $process.Kill(); throw "MSI timeout: $Name" }
    if ($process.ExitCode -notin $Expected) {
        Get-Content $log -Tail 70 | Write-Host
        throw "MSI $Name failed: $($process.ExitCode)"
    }
    if ($Reason -and $process.ExitCode -eq 1603 -and -not (Select-String -LiteralPath $log -SimpleMatch $Reason -Quiet)) {
        throw "MSI $Name failed without the expected reason: $Reason"
    }
    Write-Host "PASS: MSI $Name ($($process.ExitCode))"
}
function Assert-Binary([string]$Path, [string]$Platform) {
    $info = (Get-Item -LiteralPath $Path).VersionInfo
    $numeric = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
    if ($numeric -ne "$version.0" -or $info.FileVersion -notin @($version, "$version.0")) {
        throw "Installed binary version differs from VERSION: $Path"
    }
    $reference = Join-Path "$root\binaries\oht-$Platform" (Split-Path $Path -Leaf)
    if ((Get-FileHash $Path).Hash -ne (Get-FileHash $reference).Hash) {
        throw "Installed binary differs from the tested build: $Path"
    }
}
function Get-RegisteredDll([Microsoft.Win32.RegistryView]$View) {
    $hive = if ($InstallScope -eq 'Machine') { 'LocalMachine' } else { 'CurrentUser' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $View)
    try {
        $key = $base.OpenSubKey("Software\Classes\CLSID\$clsid\InprocServer32")
        if ($key) {
            try { return $key.GetValue('') } finally { $key.Dispose() }
        }
    } finally { $base.Dispose() }
}
function Assert-Integration([bool]$Enabled, [string]$Directory, [bool]$Associations = $Enabled) {
    foreach ($handler in 'PropertySheetHandlers','ContextMenuHandlers') {
        if ((Test-Path "$classes\AllFilesystemObjects\shellex\$handler\$clsid") -ne $Enabled) {
            throw "Unexpected Explorer registration: $handler"
        }
    }
    $types = "$classes\Applications\StandaloneStub.exe\SupportedTypes"
    if ($Associations) {
        $script:registeredExtensions = (Get-Item $types).GetValueNames()
        if ($registeredExtensions.Count -ne 80) { throw 'Incomplete list of registered checksum formats.' }
    } elseif ((Test-Path $types) -and (Get-Item $types).ValueCount) { throw 'Unexpected OpenHashTab file associations.' }
    foreach ($ext in $registeredExtensions) {
        $id = "OpenHashTab$ext"
        $open = "$classes\$id\shell\open\command"
        $with = Get-Item "$classes\$ext\OpenWithProgids" -ErrorAction SilentlyContinue
        if (($null -ne $with -and $with.GetValueNames() -contains $id) -ne $Associations) {
            throw "Unexpected OpenWithProgids entry: $ext"
        }
        if ($Associations) {
            if ((Get-Item $open).GetValue('') -ne ('"' + (Join-Path $Directory 'StandaloneStub.exe') + '" "%1"') -or
                (Get-Item "$classes\$ext").GetValue('') -ne $id) { throw "Unexpected checksum command: $ext" }
        } else {
            $key = Get-Item "$classes\$ext" -ErrorAction SilentlyContinue
            if ((Test-Path $open) -or ($key -and $key.GetValue('') -eq $id)) { throw "Stale association: $ext" }
        }
    }
}
function Assert-Installed([string]$Scope, [string]$Product, [switch]$Minimal, [switch]$NoAssociations) {
    if ($installer.ProductState($Product) -ne 5) { throw "Product is not installed: $Scope" }
    $dll = Get-RegisteredDll Registry64
    $dll32 = Get-RegisteredDll Registry32
    if (-not $dll -or -not $dll32) { throw "Missing COM registration: $Scope" }
    Assert-Binary $dll $Architecture
    Assert-Binary $dll32 x86
    $directory = Split-Path $dll
    $directory32 = Split-Path $dll32
    $script:installedFiles = @(($directory, $directory32) | Select-Object -Unique |
        ForEach-Object { Get-ChildItem -LiteralPath $_ -File } | Select-Object -ExpandProperty FullName)
    Assert-Integration (!$Minimal) $directory (!$Minimal -and !$NoAssociations)
    foreach ($flavor in 'SSE2','AVX2','AVX512','ARM64') {
        $needed = ($Architecture -eq 'arm64') -eq ($flavor -eq 'ARM64')
        if ((Test-Path "$directory\AlgorithmsDll_$flavor.dll") -ne $needed -or
            (Test-Path "$directory\AlgorithmsDll_$flavor.pdb") -ne ($needed -and $Minimal)) {
            throw "Unexpected algorithm files for $flavor"
        }
    }
    $cli = Join-Path $directory 'OpenHashTabCLI.exe'
    if ((& $cli --version) -ne $version -or $LASTEXITCODE -ne 0) { throw 'Installed CLI version mismatch.' }
    $sample = Join-Path $logDirectory 'sample with spaces.txt'
    [IO.File]::WriteAllText($sample, 'abc')
    $digest = (Get-FileHash $sample).Hash.ToLowerInvariant()
    $report = & $cli hash $sample | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $report.results[0].actual -ne $digest) { throw 'Installed CLI hash mismatch.' }
    foreach ($platform in @($Architecture, 'x86')) {
        $module = if ($platform -eq 'x86') { $dll32 } else { $dll }
        $source = "$root\binaries\oht-$platform\Tests\ShellTests.exe"
        $target = Join-Path (New-Item -ItemType Directory "$logDirectory\$platform" -Force).FullName 'ShellTests.exe'
        if (-not (Test-Path $target)) { Copy-Item $source $target }
        if ((Get-FileHash $source).Hash -ne (Get-FileHash $target).Hash) { throw 'Shell test binary mismatch.' }
        & $target $module | Write-Host
        if ($LASTEXITCODE -ne 0) { throw "Registered shell extension tests failed: $platform" }
    }
    if (!$Minimal) {
        $list = Join-Path $logDirectory 'sample list.sha256'
        [IO.File]::WriteAllText($list, "$digest *sample with spaces.txt`n")
        $sample = $list
    }
    $process = Start-Process (Join-Path $directory 'StandaloneStub.exe') -ArgumentList "`"$sample`"" -PassThru
    try {
        $opened = $false
        for ($i = 0; $i -lt 100; ++$i) {
            if ($process.HasExited) { throw "Standalone exited before opening a window ($($process.ExitCode))." }
            $process.Refresh()
            if ($process.MainWindowHandle -ne [IntPtr]::Zero) { $opened = $true; break }
            Start-Sleep -Milliseconds 100
        }
        if (-not $opened) { $process.Kill(); throw 'Standalone did not create a window.' }
        Assert-DisplayedHash $process
        [void]$process.CloseMainWindow()
        if (-not $process.WaitForExit(15000)) { $process.Kill(); throw 'Standalone did not close cleanly.' }
        if ($process.ExitCode -ne 0) { throw "Standalone failed: $($process.ExitCode)" }
    } finally {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
    Write-Host "PASS: $Scope registration and standalone launch"
    return $directory
}
function Assert-Removed([string]$Product) {
    if ($installer.ProductState($Product) -ne -1) { throw "Product remains registered: $Product" }
}
function Assert-Uninstalled([string]$Product) {
    Assert-Removed $Product
    if ((Get-RegisteredDll Registry64) -or (Get-RegisteredDll Registry32)) { throw 'Stale COM registration.' }
    Assert-Integration $false
    foreach ($file in $installedFiles) {
        if (Test-Path -LiteralPath $file) { throw "Uninstall left a file behind: $file" }
    }
}
if ($InstallScope -eq 'Both') {
    & $PSCommandPath -Stage $Stage -Architecture $Architecture -InstallScope Machine
    if ($Stage -ne 'AfterReboot') {
        & "$PSScriptRoot\Test-UserInstall.ps1" -Architecture $Architecture
    }
    return
}
if ($Stage -ne 'AfterReboot') {
    $wrongArch = if ($Architecture -eq 'x64') { 'ARM64' } else { 'x64' }
    $wrongPackage = (Get-Item "$root\installers\OpenHashTab_${InstallScope}_$wrongArch.msi").FullName
    Run-Msi "/i `"$wrongPackage`"" 'wrong-architecture-rejected' @(1603, 1633) 'This architecture is not supported by this install package!'
}
foreach ($scope in @($InstallScope)) {
    $package = (Get-Item "$root\installers\OpenHashTab_${scope}_${Architecture}.msi").FullName
    $product = Read-MsiProperty $package 'ProductCode'
    $packageVersion = Read-MsiProperty $package 'ProductVersion'
    if ($packageVersion -ne $version) { throw "MSI version '$packageVersion' differs from VERSION '$version'." }
    if ($Stage -eq 'AfterReboot') {
        if ($scope -eq 'Machine') {
            $null = Assert-Installed $scope $product
            Run-Msi "/x $product" 'machine-uninstall-after-reboot'
            Assert-Uninstalled $product
        }
        continue
    }
    $oldPackage = (Get-Item "$root\baseline\OpenHashTab_${scope}_${Architecture}.msi").FullName
    $oldProduct = Read-MsiProperty $oldPackage 'ProductCode'
    $oldVersion = Read-MsiProperty $oldPackage 'ProductVersion'
    if ($oldVersion -ne '3.1.1' -or [version]$oldVersion -ge [version]$version) {
        throw "Expected an older 3.1.1 baseline installer, received '$oldVersion'."
    }
    Run-Msi "/i `"$oldPackage`"" "$scope-baseline"
    if ($installer.ProductState($oldProduct) -ne 5) { throw 'Previous MSI did not install.' }
    Run-Msi "/i `"$package`"" "$scope-upgrade"
    Assert-Removed $oldProduct
    $directory = Assert-Installed $scope $product
    Run-Msi "/i `"$package`"" "$scope-repeat"
    $null = Assert-Installed $scope $product
    $stub = Join-Path $directory 'StandaloneStub.exe'
    Remove-Item $stub
    Run-Msi "/fa $product" "$scope-repair"
    if (-not (Test-Path $stub)) { throw 'Repair did not restore the deleted executable.' }
    $null = Assert-Installed $scope $product
    Run-Msi "/i `"$oldPackage`"" "$scope-downgrade-rejected" @(1603) 'A newer version of OpenHashTab is already installed.'
    $null = Assert-Installed $scope $product
    Run-Msi "/x $product" "$scope-uninstall"
    Assert-Uninstalled $product

    foreach ($previous in '3.1.2', '3.1.3', '3.1.4') {
        $released = (Get-Item "$root\baseline\released-$previous\OpenHashTab_${scope}_${Architecture}.msi").FullName
        $releasedProduct = Read-MsiProperty $released 'ProductCode'
        if ((Read-MsiProperty $released 'ProductVersion') -ne $previous) { throw "Expected published $previous installer." }
        Run-Msi "/i `"$released`"" "$scope-$previous-baseline"
        if ($installer.ProductState($releasedProduct) -ne 5) { throw "The published $previous MSI did not install." }
        Run-Msi "/i `"$package`"" "$scope-upgrade-from-$previous"
        Assert-Removed $releasedProduct
        $null = Assert-Installed $scope $product
        Run-Msi "/x $product" "$scope-uninstall-after-$previous-upgrade"
        Assert-Uninstalled $product
    }
    # A custom install must leave the test machine's existing association untouched.
    $extension = "$classes\.k12-264"
    $created = !(Test-Path $extension)
    if ($created) { $null = New-Item $extension -Value 'InstallerTest.Previous' }
    try {
        $previousHandler = (Get-Item $extension).GetValue('')
        Run-Msi "/i `"$package`" ADDLOCAL=ShExt,PropSheet,ContextMenu REMOVE=FileAssociations" "$scope-no-associations"
        $null = Assert-Installed $scope $product -NoAssociations
        if ((Get-Item $extension).GetValue('') -ne $previousHandler) { throw 'Installation changed the previous handler.' }
        Run-Msi "/x $product" "$scope-no-associations-uninstall"
        Assert-Uninstalled $product
        if ((Get-Item $extension).GetValue('') -ne $previousHandler) { throw 'Uninstall changed the previous handler.' }
        Run-Msi "/i `"$package`" ADDLOCAL=ShExt,Pdb REMOVE=PropSheet,ContextMenu,FileAssociations" "$scope-custom"
        $null = Assert-Installed $scope $product -Minimal
        if ((Get-Item $extension).GetValue('') -ne $previousHandler) { throw 'Custom installation changed the handler.' }
        Run-Msi "/x $product" "$scope-custom-uninstall"
        Assert-Uninstalled $product
        if ((Get-Item $extension).GetValue('') -ne $previousHandler) { throw 'Uninstall changed the handler.' }
    } finally {
        if ($created) { Remove-Item -LiteralPath $extension }
    }
}
if ($Stage -eq 'BeforeReboot') {
    $package = (Get-Item "$root\installers\OpenHashTab_Machine_${Architecture}.msi").FullName
    Run-Msi "/i `"$package`"" 'install-for-reboot'
}
Write-Host "PASS: $Architecture installer lifecycle ($Stage)"

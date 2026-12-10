[CmdletBinding()]
param(
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'

$base = 'https://raw.githubusercontent.com'
$release = 'https://github.com'
$downloads = [ordered]@{
    'MeowModAnalyzer.ps1' = @(
        "$base/MeowTonynoh/MeowModAnalyzer/refs/heads/main/MeowModAnalyzer.ps1"
        '3ad6bb1036c3ba1e5dee3810520472b1e894e992a2e560294dbd848320cd8f7d'
    )
    'aguascript.ps1' = @(
        "$base/AguaConGas17/Powershells/main/aguascript.ps1"
        '0c8e839d5912b878dcedc957c0b463f9f13190aab26c6588581cbfc63e18d819'
    )
    'macro_scanner.ps1' = @(
        "$base/noobscreenshare/ss_starter/refs/heads/main/macro_scanner.ps1"
        '56b3b7f9ade1bae9986d0acea9b713310a5ead834665dbe7b2d08af9a545f234'
    )
    'JVM.ps1' = @(
        "$base/piespeas/MyPowerShellScripts-ssing/refs/heads/main/JVM.ps1"
        '806c43e465d8b177a0ff418d6ba2bb75c60f3a599274b629bbe08268f5e4de45'
    )
    'JARParser.ps1' = @(
        "$base/l4rpsucks/Scripts/refs/heads/main/JARParser.ps1"
        'fab1e455d6f993c3acbdb21f9c03ea37c64a775b719df904350984cf020b0882'
    )
    'CheckDeletedUSN.exe' = @(
        "$release/Orbdiff/CheckDeletedUSN/releases/download/v0.2.1/CheckDeletedUSN.exe"
        '3cc655225c8f9b829ad446e4390c5c738f8e3ddb560493a52ee269aa00aadf42'
    )
    'PECmd.exe' = @(
        "$release/NoDiff-del/JARs/releases/download/Jar/PECmd.exe"
        '699765c9a33bfd59e5d4aae53d026ac272c08e7c39d049d2f610c931349735aa'
    )
    'xxstrings64.exe' = @(
        "$release/NoDiff-del/JARs/releases/download/Jar/xxstrings64.exe"
        'ab1369fe925f98cc70d67b8270168dcd2ddba907a807ebbac126d20b2d71dfd7'
    )
}

function Write-DownloadStatus([string]$Text) {
    $width = [Math]::Max($script:downloadStatusWidth, $Text.Length)
    Write-Host ("`r" + $Text.PadRight($width)) -NoNewline
    $script:downloadStatusWidth = $Text.Length
}

function Clear-DownloadStatus {
    if ($script:downloadStatusWidth) {
        Write-Host ("`r" + (' ' * $script:downloadStatusWidth) + "`r") -NoNewline
        $script:downloadStatusWidth = 0
    }
}

function Get-VerifiedDownload($Name, $Uri, $ExpectedHash, $Destination) {
    $ProgressPreference = 'SilentlyContinue'
    Write-DownloadStatus "Downloading $Name..."
    try {
        if ($Destination) {
            $partialPath = "$Destination.part"
            Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $partialPath -TimeoutSec 60
            $bytes = [IO.File]::ReadAllBytes($partialPath)
        } else {
            $response = Invoke-WebRequest -UseBasicParsing -Uri $Uri -TimeoutSec 60
            $bytes = $response.RawContentStream.ToArray()
        }
    } catch {
        throw "$Name (download failed): $($_.Exception.GetBaseException().Message)"
    }

    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        $actual = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '')
    } finally {
        $sha256.Dispose()
    }
    if ($actual -ne $ExpectedHash) {
        throw [IO.InvalidDataException]::new("$Name (hash mismatch)")
    }
    if ($Destination) {
        [IO.File]::Move($partialPath, $Destination)
    } else {
        return [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF)
    }
}

function Set-LocalDependencies($Name, $Replacements) {
    $source = $scripts[$Name]
    foreach ($before in $Replacements.Keys) {
        if (-not $source.Contains($before)) {
            throw "Cannot configure the verified local dependencies for $Name."
        }
        $source = $source.Replace($before, $Replacements[$before])
    }
    $scripts[$Name] = $source
}

function Invoke-ScriptWindow($Name, [switch]$Detached) {
    $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $source = $scripts[$Name]
    $chunkSize = 30000
    $chunks = [Collections.Generic.List[string]]::new()
    $offset = 0
    while ($offset -lt $source.Length) {
        $length = [Math]::Min($chunkSize, $source.Length - $offset)
        if (($offset + $length) -lt $source.Length -and [char]::IsHighSurrogate($source[$offset + $length - 1])) {
            $length--
        }
        $chunks.Add($source.Substring($offset, $length))
        $offset += $length
    }

    $command = @'
$dependencyFolder = $env:SS_STARTER_STEP_DEPENDENCIES; $Host.UI.RawUI.WindowTitle = 'SS Starter - ' + $env:SS_STARTER_STEP_NAME; & (& { $count = [int]$env:SS_STARTER_STEP_CHUNKS; Remove-Item Env:SS_STARTER_STEP_CHUNKS,Env:SS_STARTER_STEP_DEPENDENCIES,Env:SS_STARTER_STEP_NAME -ErrorAction SilentlyContinue; $builder = New-Object Text.StringBuilder; for ($i = 0; $i -lt $count; $i++) { $var = 'SS_STARTER_STEP_SOURCE_' + $i; [void]$builder.Append([Environment]::GetEnvironmentVariable($var, 'Process')); Remove-Item ('Env:' + $var) }; [ScriptBlock]::Create($builder.ToString()) })
'@
    $variables = @{
        SS_STARTER_STEP_CHUNKS = [string]$chunks.Count
        SS_STARTER_STEP_NAME = $Name
    }
    if (-not $Detached) {
        $variables['SS_STARTER_STEP_DEPENDENCIES'] = $stage
    }
    for ($i = 0; $i -lt $chunks.Count; $i++) {
        $variables["SS_STARTER_STEP_SOURCE_$i"] = $chunks[$i]
    }
    $previous = @{}
    $child = $null
    try {
        foreach ($variable in $variables.Keys) {
            $previous[$variable] = [Environment]::GetEnvironmentVariable($variable, 'Process')
            [Environment]::SetEnvironmentVariable($variable, $variables[$variable], 'Process')
        }
        $arguments = "-NoLogo -NoProfile -NoExit -Command $command"
        if ($Detached) {
            [SSStarter.ScriptJob]::StartDetached($powerShell, $arguments)
        } else {
            $child = [SSStarter.ScriptJob]::Start($job, $powerShell, $arguments)
        }
    } finally {
        foreach ($variable in $previous.Keys) {
            [Environment]::SetEnvironmentVariable($variable, $previous[$variable], 'Process')
        }
    }

    if ($child) {
        try {
            while (-not $child.WaitOne(250)) { }
        } finally {
            $child.Dispose()
        }
    }
}

function Initialize-ScriptJob {
    if ('SSStarter.ScriptJob' -as [type]) { return }
    Add-Type -Name ScriptJob -Namespace SSStarter -UsingNamespace System.ComponentModel,System.Text,System.Threading,Microsoft.Win32.SafeHandles -MemberDefinition @'
private const uint KillOnJobClose = 0x2000;
private const int ExtendedLimitInformation = 9;
private const int JobListAttribute = 0x0002000D;
private const uint ExtendedStartupInfoPresent = 0x00080000;
private const uint CreateNewConsole = 0x10;

[StructLayout(LayoutKind.Sequential)]
private struct BasicLimits {
    public long ProcessTimeLimit, JobTimeLimit;
    public uint LimitFlags;
    public UIntPtr MinimumWorkingSet, MaximumWorkingSet;
    public uint ActiveProcessLimit;
    public UIntPtr Affinity;
    public uint PriorityClass, SchedulingClass;
}

[StructLayout(LayoutKind.Sequential)]
private struct IoCounters {
    public ulong Reads, Writes, OtherOperations, ReadBytes, WrittenBytes, OtherBytes;
}

[StructLayout(LayoutKind.Sequential)]
private struct ExtendedLimits {
    public BasicLimits Basic;
    public IoCounters Io;
    public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemory, PeakJobMemory;
}

[StructLayout(LayoutKind.Sequential)]
private struct StartupInfo {
    public int Size;
    public IntPtr Reserved, Desktop, Title;
    public uint X, Y, XSize, YSize, Columns, Rows, FillAttribute, Flags;
    public ushort ShowWindow, ReservedSize;
    public IntPtr ReservedBytes, StdInput, StdOutput, StdError;
}

[StructLayout(LayoutKind.Sequential)]
private struct ExtendedStartupInfo {
    public StartupInfo Startup;
    public IntPtr Attributes;
}

[StructLayout(LayoutKind.Sequential)]
private struct ProcessInfo {
    public IntPtr Process, Thread;
    public uint ProcessId, ThreadId;
}

[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
private static extern IntPtr CreateJobObject(IntPtr security, string name);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref ExtendedLimits limits, int size);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);

[DllImport("kernel32.dll", SetLastError = true)]
private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
    IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);

[DllImport("kernel32.dll")]
private static extern void DeleteProcThreadAttributeList(IntPtr list);

[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processSecurity,
    IntPtr threadSecurity, bool inheritHandles, uint flags, IntPtr environment, string directory,
    ref ExtendedStartupInfo startup, out ProcessInfo process);

[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr handle);

private sealed class ProcessWaitHandle : WaitHandle {
    public ProcessWaitHandle(IntPtr process) {
        SafeWaitHandle = new SafeWaitHandle(process, true);
    }
}

public static IntPtr Create() {
    IntPtr job = CreateJobObject(IntPtr.Zero, null);
    if (job == IntPtr.Zero) { throw new Win32Exception(); }

    ExtendedLimits limits = new ExtendedLimits();
    limits.Basic.LimitFlags = KillOnJobClose;
    if (!SetInformationJobObject(job, ExtendedLimitInformation, ref limits, Marshal.SizeOf(limits))) {
        Win32Exception error = new Win32Exception();
        CloseHandle(job);
        throw error;
    }
    return job;
}

public static WaitHandle Start(IntPtr job, string application, string arguments) {
    IntPtr size = IntPtr.Zero;
    InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
    if (size == IntPtr.Zero) { throw new Win32Exception(); }

    IntPtr attributes = Marshal.AllocHGlobal(size);
    IntPtr jobList = IntPtr.Zero;
    bool initialized = false;
    try {
        initialized = InitializeProcThreadAttributeList(attributes, 1, 0, ref size);
        if (!initialized) { throw new Win32Exception(); }

        jobList = Marshal.AllocHGlobal(IntPtr.Size);
        Marshal.WriteIntPtr(jobList, job);
        if (!UpdateProcThreadAttribute(attributes, 0, (IntPtr)JobListAttribute, jobList,
            (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
            throw new Win32Exception();
        }

        ExtendedStartupInfo startup = new ExtendedStartupInfo();
        startup.Startup.Size = Marshal.SizeOf(startup);
        startup.Attributes = attributes;
        ProcessInfo process;
        StringBuilder command = new StringBuilder("\"" + application + "\" " + arguments);
        if (!CreateProcess(application, command, IntPtr.Zero, IntPtr.Zero, false,
            ExtendedStartupInfoPresent | CreateNewConsole, IntPtr.Zero, null, ref startup, out process)) {
            throw new Win32Exception();
        }
        CloseHandle(process.Thread);
        return new ProcessWaitHandle(process.Process);
    } finally {
        if (initialized) { DeleteProcThreadAttributeList(attributes); }
        Marshal.FreeHGlobal(jobList);
        Marshal.FreeHGlobal(attributes);
    }
}

public static void StartDetached(string application, string arguments) {
    ExtendedStartupInfo startup = new ExtendedStartupInfo();
    startup.Startup.Size = Marshal.SizeOf(typeof(StartupInfo));
    ProcessInfo process;
    StringBuilder command = new StringBuilder("\"" + application + "\" " + arguments);
    if (!CreateProcess(application, command, IntPtr.Zero, IntPtr.Zero, false,
        CreateNewConsole, IntPtr.Zero, null, ref startup, out process)) {
        throw new Win32Exception();
    }
    CloseHandle(process.Thread);
    CloseHandle(process.Process);
}
'@
}

function Open-FolderAndWait($Target) {
    $pollIntervalMilliseconds = 50
    $existing = [SSStarter.StarterWindow]::ExplorerWindows()
    try {
        Start-Process -FilePath $Target -Verb opennewwindow -ErrorAction Stop
    } catch {
        $explorer = Join-Path $env:SystemRoot 'explorer.exe'
        Start-Process -FilePath $explorer -ArgumentList ('/n,"{0}"' -f $Target)
    }

    $openedHandle = $null
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not $openedHandle -and $timer.Elapsed.TotalSeconds -lt 20) {
        $newWindows = @([SSStarter.StarterWindow]::ExplorerWindows() | Where-Object { $_ -notin $existing })
        if ($newWindows.Count) { $openedHandle = $newWindows[0] }
        else { Start-Sleep -Milliseconds $pollIntervalMilliseconds }
    }
    if (-not $openedHandle) {
        Write-Warning "Explorer did not report a new window for $Target."
        return
    }
    while ([SSStarter.StarterWindow]::IsWindow([IntPtr]$openedHandle)) {
        Start-Sleep -Milliseconds $pollIntervalMilliseconds
    }
}

$stage = $null
$script:downloadStatusWidth = 0
$job = [IntPtr]::Zero
try {
    if (-not $VerifyOnly) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'please run with admin permissions!'
        }
    }

    $stage = Join-Path ([IO.Path]::GetTempPath()) ('ss-starter-' + [guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $stage)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $scripts = @{}
    $verifiedDownloads = @{}
    $hashMismatches = [Collections.Generic.List[string]]::new()
    $otherIssues = [Collections.Generic.List[string]]::new()
    foreach ($name in $downloads.Keys) {
        $uri, $hash = $downloads[$name]
        try {
            if ($name.EndsWith('.ps1')) {
                $scripts[$name] = Get-VerifiedDownload $name $uri $hash
            } else {
                Get-VerifiedDownload $name $uri $hash (Join-Path $stage $name)
            }
            $verifiedDownloads[$name] = $true
        } catch [IO.InvalidDataException] {
            $hashMismatches.Add($_.Exception.Message)
        } catch {
            $otherIssues.Add($_.Exception.Message)
        }
    }
    $hadFailures = $verifiedDownloads.Count -ne $downloads.Count

    $localDependencies = [ordered]@{
        'aguascript.ps1' = @{
            Files = @('CheckDeletedUSN.exe')
            Replacements = [ordered]@{
                '$checkDJ = "$env:TEMP\CheckDeletedUSN.exe"' = '$checkDJ = Join-Path $dependencyFolder "CheckDeletedUSN.exe"'
                'Invoke-WebRequest -Uri $checkDJUri -UseBasicParsing -OutFile $checkDJ -ErrorAction Stop' = ''
            }
        }
        'JARParser.ps1' = @{
            Files = @('PECmd.exe', 'xxstrings64.exe')
            Replacements = [ordered]@{
                '$pecmdPath = "$env:TEMP\PECmd.exe"' = '$pecmdPath = Join-Path $dependencyFolder "PECmd.exe"'
                '$xxstringsPath = "$env:TEMP\xxstrings64.exe"' = '$xxstringsPath = Join-Path $dependencyFolder "xxstrings64.exe"'
                'Invoke-WebRequest -Uri $pecmdUrl -OutFile $pecmdPath' = ''
                'Invoke-WebRequest -Uri $xxstringsUrl -OutFile $xxstringsPath' = ''
            }
        }
    }
    foreach ($name in $localDependencies.Keys) {
        if (-not $scripts.ContainsKey($name)) { continue }
        $dependency = $localDependencies[$name]
        $missing = @($dependency.Files | Where-Object { -not $verifiedDownloads.ContainsKey($_) })
        if ($missing.Count) {
            $scripts.Remove($name)
            $otherIssues.Add(("Skipping {0} (unverified dependencies: {1})." -f $name, ($missing -join ', ')))
            continue
        }
        try {
            Set-LocalDependencies $name $dependency.Replacements
        } catch {
            $scripts.Remove($name)
            $hadFailures = $true
            $otherIssues.Add($_.Exception.Message)
        }
    }
    Clear-DownloadStatus
    foreach ($message in $hashMismatches) { Write-Host $message -ForegroundColor Red }
    foreach ($message in $otherIssues) { Write-Host $message -ForegroundColor Yellow }
    Write-Host '^_^'

    if ($VerifyOnly) {
        if ($hadFailures) { exit 1 }
        return
    }

    if ($scripts.Count) {
        Initialize-ScriptJob
        $job = [SSStarter.ScriptJob]::Create()
    }

    if (-not ('SSStarter.StarterWindow' -as [type])) { Add-Type -Name StarterWindow -Namespace SSStarter -UsingNamespace System.Collections.Generic,System.Text -MemberDefinition @'
[DllImport("user32.dll")]
public static extern bool IsWindow(IntPtr hWnd);

[DllImport("user32.dll")]
private static extern bool EnumWindows(EnumWindowsCallback callback, IntPtr parameter);

[DllImport("user32.dll", CharSet = CharSet.Unicode)]
private static extern int GetClassName(IntPtr handle, StringBuilder className, int capacity);

private delegate bool EnumWindowsCallback(IntPtr handle, IntPtr parameter);

public static IntPtr[] ExplorerWindows() {
    var handles = new List<IntPtr>();
    var className = new StringBuilder(64);
    EnumWindows(delegate(IntPtr handle, IntPtr parameter) {
        GetClassName(handle, className, className.Capacity);
        if (className.ToString() == "CabinetWClass") {
            handles.Add(handle);
        }
        return true;
    }, IntPtr.Zero);
    return handles.ToArray();
}
'@ }
    if ($scripts.ContainsKey('MeowModAnalyzer.ps1')) { Invoke-ScriptWindow 'MeowModAnalyzer.ps1' -Detached }
    foreach ($name in 'aguascript.ps1', 'macro_scanner.ps1', 'JVM.ps1', 'JARParser.ps1') {
        if ($scripts.ContainsKey($name)) { Invoke-ScriptWindow $name }
    }

    foreach ($drive in [IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -in 'Fixed', 'Removable' } | Sort-Object Name) {
        if (-not $drive.IsReady) { continue }

        $recycleBin = Join-Path $drive.RootDirectory.FullName '$Recycle.Bin'
        if ([IO.Directory]::Exists($recycleBin)) {
            Open-FolderAndWait $recycleBin
        }
    }

    $shell = New-Object -ComObject Shell.Application
    $recent = $shell.NameSpace('shell:Recent')
    if ($recent) { Open-FolderAndWait $recent.Self.Path }
    else { Write-Warning 'Windows did not resolve shell:Recent.' }

    foreach ($folder in @($env:TEMP, (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine'))) {
        if (Test-Path -LiteralPath $folder -PathType Container) {
            Open-FolderAndWait (Get-Item -LiteralPath $folder).FullName
        } else {
            Write-Warning "Folder does not exist: $folder"
        }
    }
    if ($hadFailures) { exit 1 }
} catch {
    Clear-DownloadStatus
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
} finally {
    if ($job -ne [IntPtr]::Zero) { [void][SSStarter.ScriptJob]::CloseHandle($job) }
    if ($stage -and [IO.Directory]::Exists($stage)) {
        try {
            [IO.Directory]::Delete($stage, $true)
        } catch {
            Write-Warning "Could not remove the temporary folder $stage. $($_.Exception.Message)"
        }
    }
}

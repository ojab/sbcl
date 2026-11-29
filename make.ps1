param(
    [string]$XCHost = 'sbcl',
    [string]$Prefix = "$env:PROGRAMFILES\sbcl",
    [string]$CC = '',
    [string]$Linker = '',
    [string]$DynamicSpaceSize = '',
    [string[]]$WithFeatures = @(),
    [string[]]$WithoutFeatures = @(),
    [string[]]$WithoutContribs = @(),
    [switch]$Fancy,
    [switch]$NoContribs,
    [switch]$Resume
)

$ErrorActionPreference = 'Stop'
$script:Root = $PSScriptRoot
$script:XCHost = $XCHost
$script:XCHostCore = $null
$script:ContribBlocklist = @('sb-perf') + $WithoutContribs
$script:BuiltContribs = @()
if (-not $CC) {
    $CC = if ($env:CC) { $env:CC } else { 'cl' }
}
if (-not $Linker) {
    $Linker = if ($env:LD) { $env:LD } else { 'link' }
}
$script:CC = $CC
$script:Linker = $Linker
$env:CC = $script:CC
$env:LD = $script:Linker

function Invoke-Checked {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = $script:Root
    )
    Push-Location $WorkingDirectory
    $nativeArguments = @($Arguments | ForEach-Object { $_ -replace '"', '\"' })
    try {
        & $FilePath @nativeArguments
        $status = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    if ($status -ne 0) {
        throw "$FilePath failed with exit code $status"
    }
}

function Invoke-LispText {
    param(
        [string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$InputText
    )
    # Windows PowerShell prefixes piped text with a UTF-8 preamble, and SBCL
    # decodes a pipe with the ANSI code page. Load a file instead.
    $inputFile = [System.IO.Path]::GetTempFileName()
    try {
        [System.IO.File]::WriteAllText($inputFile, $InputText,
            [System.Text.UTF8Encoding]::new($false))
        Invoke-Checked -FilePath $FilePath `
            -Arguments ($Arguments + @('--load', $inputFile, '--quit'))
    } finally {
        Remove-Item -LiteralPath $inputFile -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-HostLisp {
    param([Parameter(Mandatory = $true)][string]$InputText)
    $arguments = @('--no-userinit', '--no-sysinit', '--disable-debugger')
    if ($script:XCHostCore) {
        $arguments = @('--core', $script:XCHostCore) + $arguments
    }
    Invoke-LispText -FilePath $script:XCHost -Arguments $arguments -InputText $InputText
}

function Invoke-Git {
    param([string[]]$Arguments)
    $result = & git @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed"
    }
    return $result
}

function Set-BuildVersion {
    $versionFile = Join-Path $script:Root 'version.lisp-expr'
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        if (Test-Path $versionFile) { return }
        throw 'Git is required unless version.lisp-expr already exists'
    }
    $head = Invoke-Git @('rev-parse', 'HEAD')
    $branch = & git symbolic-ref --short -q HEAD
    if (-not $branch) { $branch = 'HEAD' }
    $base = Invoke-Git @('merge-base', 'HEAD', 'origin/master')
    $tag = Invoke-Git @('describe', '--tags', '--match=sbcl*', '--abbrev=0', $base)
    $release = $tag -replace '^sbcl[_-]', '' -replace '_', '.'
    $rootCount = @(Invoke-Git @('rev-list', $base, '--not', $tag)).Count
    $branchCount = @(Invoke-Git @('rev-list', 'HEAD', '--not', $base)).Count
    $hash = if ($env:NO_GIT_HASH_IN_VERSION) { '' } else { '-' + (Invoke-Git @('rev-parse', '--short', $head)) }
    & git diff HEAD --no-ext-diff --quiet --exit-code
    $dirty = if ($LASTEXITCODE -eq 0) { '' } else { '-WIP' }
    $rootPretty = if ($rootCount -eq 0) { '' } else { ".$rootCount" }
    if ($base -eq $head) {
        if ($rootCount -eq 0) {
            $version = "$release$dirty"
        } else {
            $version = "$release.$rootCount$hash$dirty"
        }
    } else {
        $version = "$release$rootPretty.$branch.$branchCount$hash$dirty"
    }
    @(
        ';;; This file is auto-generated using make.ps1. Every time'
        ';;; you re-run make.ps1, this file will be overwritten if you are'
        ';;; working from a Git checkout.'
        '"' + $version + '"'
    ) | Set-Content $versionFile -Encoding ascii
}

function Clear-NativeBuild {
    foreach ($path in 'output', 'obj', 'local-target-features.lisp-expr') {
        if (Test-Path $path) { Remove-Item $path -Recurse -Force }
    }
    $runtimeFiles = @(
        'Config', 'target-arch-os.h', 'target-arch.h', 'target-os.h',
        'target-lispregs.h', 'sbcl.exe', 'sbcl.pdb', 'sbcl.ilk', 'sbcl.map',
        'sbcl.mk', 'sbcl.lib', 'sbcl.exp', 'msvc-runtime.def', 'msvc-asm.inc'
    )
    foreach ($name in $runtimeFiles) {
        $path = Join-Path 'src/runtime' $name
        if (Test-Path $path) { Remove-Item $path -Force }
    }
    if (Test-Path 'src/runtime/genesis') {
        Remove-Item 'src/runtime/genesis' -Recurse -Force
    }
    Get-ChildItem 'src/runtime', 'tools-for-build' -Filter '*.obj' -File -ErrorAction SilentlyContinue |
        Remove-Item -Force
    Get-ChildItem 'tools-for-build' -Filter '*.exe' -File -ErrorAction SilentlyContinue |
        Remove-Item -Force
    $tlsfObject = 'tlsf-bsd/tlsf/tlsf.obj'
    if (Test-Path $tlsfObject) { Remove-Item $tlsfObject -Force }
}

function Set-NativeConfiguration {
    New-Item -ItemType Directory -Force 'output', 'obj', 'src/runtime/genesis' | Out-Null
    "SBCL_PREFIX='$Prefix'" | Set-Content 'output/prefix.def' -Encoding ascii
    $DynamicSpaceSize | Set-Content 'output/dynamic-space-size.txt' -Encoding ascii
    $buildId = '"{0}-{1}-{2}"' -f $env:COMPUTERNAME, $env:USERNAME, (Get-Date -Format 'yyyy-MM-dd-HH-mm-ss')
    $buildId | Set-Content 'output/build-id.inc' -Encoding ascii

    $forwarded = @{
        'Config' = 'include Config.x86-64-win32'
        'target-arch.h' = '#include "x86-64-arch.h"'
        'target-lispregs.h' = '#include "x86-64-lispregs.h"'
        'target-arch-os.h' = '#include "x86-64-win32-os.h"'
        'target-os.h' = '#include "win32-os.h"'
    }
    foreach ($entry in $forwarded.GetEnumerator()) {
        $entry.Value | Set-Content (Join-Path 'src/runtime' $entry.Key) -Encoding ascii
    }

    Invoke-Checked nmake @('-f', 'Makefile-msvc', 'avx2.exe', 'determine-endianness.exe',
                           'ucrt-test.exe', 'os-provides-wakebyaddr-test.exe') 'tools-for-build'
    & 'tools-for-build/determine-endianness.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Endianness probe failed' }
    & 'tools-for-build/avx2.exe'
    $avx2 = $LASTEXITCODE -eq 0
    if (-not $avx2) { $script:ContribBlocklist += 'sb-simd' }
    & 'tools-for-build/ucrt-test.exe'
    $ucrt = $LASTEXITCODE -eq 104
    & 'tools-for-build/os-provides-wakebyaddr-test.exe'
    $futex = $LASTEXITCODE -eq 104

    $features = @(
        ':win32', ':msvc', ':os-provides-dlopen', ':sb-thread', ':sb-safepoint',
        ':sb-simd-pack', ':sb-simd-pack-256', ':avx2', ':sb-simd-pack-512',
        ':avx512', ':immobile-space', ':little-endian'
    )
    if ($ucrt) { $features += ':ucrt' }
    if ($futex) { $features += ':sb-futex' }
    if ($Fancy) {
        $features += ':sb-core-compression', ':sb-xref-for-internals', ':sb-after-xc-core'
    }
    $features += $WithFeatures | ForEach-Object { ':' + $_.TrimStart([char]':').ToLowerInvariant() }
    $features += Get-Content 'crossbuild-runner/backends/x86-64/features' |
        Where-Object { $_ -match '\S' }
    $without = $WithoutFeatures | ForEach-Object { ':' + $_.TrimStart([char]':').ToLowerInvariant() }
    $lines = @(
        ';;;; This is a machine-generated file. Please do not edit it by hand.'
        ';;;; See make.ps1.'
        '(lambda (features) (set-difference (union features (list :x86-64'
        ($features -join ' ')
        (')) (list' + $(if ($without) { ' ' + ($without -join ' ') } else { '' }) + ')))')
    )
    $lines | Set-Content 'local-target-features.lisp-expr' -Encoding ascii

    @(
        'SBCL_TEST_HOST="' + $script:XCHost + '"'
        'SBCL_XC_HOST="' + $script:XCHost + ' --no-userinit --no-sysinit"; export SBCL_XC_HOST'
        'SBCL_TOOLCHAIN="msvc"; export SBCL_TOOLCHAIN'
        'CC="' + $script:CC + '"; export CC'
        'LD="' + $script:Linker + '"; export LD'
        'SBCL_CONTRIB_BLOCKLIST=" ' + ($script:ContribBlocklist -join ' ') + '"; export SBCL_CONTRIB_BLOCKLIST'
    ) | Set-Content 'output/build-config' -Encoding ascii
}

function Assert-GenesisHeaders {
    function Get-HeaderMap([string]$directory) {
        $root = (Resolve-Path $directory).Path
        $map = @{}
        Get-ChildItem $directory -Recurse -File | ForEach-Object {
            $relative = $_.FullName.Substring($root.Length).TrimStart('\', '/')
            $map[$relative] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
        }
        return $map
    }
    $first = Get-HeaderMap 'src/runtime/genesis'
    $second = Get-HeaderMap 'output/genesis-2'
    $names = @($first.Keys + $second.Keys | Sort-Object -Unique)
    foreach ($name in $names) {
        if (-not $first.ContainsKey($name) -or -not $second.ContainsKey($name) -or
            $first[$name] -ne $second[$name]) {
            throw "Genesis header mismatch: $name"
        }
    }
}

function Build-NativeRuntime {
    Invoke-Checked nmake @('-f', 'Makefile-msvc', 'clean') 'src/runtime'
    Invoke-Checked nmake @('-f', 'Makefile-msvc', 'all') 'src/runtime'
    Invoke-Checked nmake @('-f', 'Makefile-msvc', 'grovel-headers.exe') 'tools-for-build'
    $groveled = & 'tools-for-build/grovel-headers.exe'
    if ($LASTEXITCODE -ne 0) { throw 'Header groveling failed' }
    $groveled | Set-Content 'output/stuff-groveled-from-headers.lisp' -Encoding ascii
    (Get-Item 'output/stuff-groveled-from-headers.lisp').LastWriteTime =
        (Get-Item 'tools-for-build/grovel-headers.c').LastWriteTime
}

function Build-NativeCore {
    if (-not $Resume) {
        Invoke-HostLisp '(load "loader.lisp") (load-sbcl-file "make-host-1.lisp")'
        Build-NativeRuntime
        Invoke-HostLisp '(load "loader.lisp") (load-sbcl-file "make-host-2.lisp")'
        Invoke-HostLisp '(load "loader.lisp") (load-sbcl-file "make-genesis-2.lisp")'
        Assert-GenesisHeaders
    }

    $runtime = Join-Path $script:Root 'src/runtime/sbcl.exe'
    $coldCore = Join-Path $script:Root 'output/cold-sbcl.core'
    Invoke-Checked $runtime @('--core', $coldCore, '--lose-on-corruption', '--no-sysinit',
        '--no-userinit', '--disable-debugger', '--eval', '(sb-fasl::!warm-load "src/cold/warm.lisp")', '--quit')
    $warmForms = @'
(sb-fasl::!warm-load "make-target-2-load.lisp")
(setf (extern-alien "gc_coalesce_string_literals" char) 2)
(setf sb-c::*merge-pathnames* t)
(setq sb-c::*name-context-file-path-selector* 'truename)
(setq sb-c::*check-consistency* nil)
(let ((sb-ext:*invoke-debugger-hook* (prog1 sb-ext:*invoke-debugger-hook* (sb-ext:enable-debugger))))
  (sb-ext:save-lisp-and-die "output/sbcl.core"))
'@
    Invoke-LispText $runtime @('--noinform', '--core', $coldCore, '--lose-on-corruption',
        '--no-sysinit', '--no-userinit', '--noprint') -InputText $warmForms
    $core = Join-Path $script:Root 'output/sbcl.core'
    $validate = @'
(load "validate-float.lisp")
(check-float-file "output/xfloat-math.lisp-expr")
(ignore-errors (delete-file "output/reorg.core"))
'@
    Invoke-LispText $runtime @('--noinform', '--core', $core, '--no-sysinit',
        '--no-userinit', '--noprint') -InputText $validate
}

function Invoke-Contrib {
    param([string]$Name, [string[]]$Dependencies = @())
    if ($script:ContribBlocklist -contains $Name) { return }
    $runtime = Join-Path $script:Root 'src/runtime/sbcl.exe'
    $core = Join-Path $script:Root 'output/sbcl.core'
    $arguments = @('--noinform', '--core', $core, '--lose-on-corruption', '--disable-debugger',
        '--no-sysinit', '--no-userinit', '--load', '../make-contrib.lisp', $Name) + $Dependencies
    Invoke-Checked $runtime $arguments (Join-Path $script:Root "contrib/$Name")
    $script:BuiltContribs += $Name
}

function Build-Asdf {
    $destination = Join-Path $script:Root 'obj/sbcl-home/contrib'
    New-Item -ItemType Directory -Force $destination | Out-Null
    $runtime = Join-Path $script:Root 'src/runtime/sbcl.exe'
    $core = Join-Path $script:Root 'output/sbcl.core'
    $base = @('--noinform', '--core', $core, '--lose-on-corruption', '--disable-debugger',
        '--no-sysinit', '--no-userinit', '--eval',
        '(setf (sb-ext:readtable-base-char-preference *readtable*) :both)')
    foreach ($name in 'uiop', 'asdf') {
        $output = Join-Path $destination "$name.fasl"
        $expression = "(compile-file #p`"SYS:CONTRIB;ASDF;$($name.ToUpperInvariant()).LISP`" :print nil :output-file (merge-pathnames (parse-native-namestring `"$($output -replace '\\', '/')`")))"
        Invoke-Checked $runtime ($base + @('--eval', $expression)) (Join-Path $script:Root 'contrib/asdf')
    }
}

function Build-NativeContribs {
    if ($NoContribs) { return }
    $env:CC = $script:CC
    $env:LD = $script:Linker
    $env:CFLAGS = ''
    $env:SBCL_TOP = '../../'
    $env:SBCL_HOME = Join-Path $script:Root 'obj/sbcl-home'
    $env:HOME = $env:USERPROFILE
    $env:XDG_CACHE_HOME = Join-Path $env:USERPROFILE '.cache'
    $env:XDG_CONFIG_HOME = Join-Path $env:USERPROFILE '.config'
    $env:XDG_DATA_HOME = Join-Path $env:USERPROFILE '.local/share'
    $env:XDG_DATA_DIRS = $env:SBCL_HOME
    $env:XDG_CONFIG_DIRS = $env:SBCL_HOME
    $order = @(
        'sb-posix', 'sb-bsd-sockets', 'sb-introspect', 'sb-cltl2', 'sb-aclrepl',
        'sb-sprof', 'sb-capstone', 'sb-rotate-byte', 'sb-md5', 'sb-executable',
        'sb-gmp', 'sb-mpfr', 'sb-concurrency', 'sb-queue', 'sb-rt',
        'sb-simple-streams', 'sb-cover', 'sb-simd'
    )
    $dependencies = @{
        'sb-md5' = @('sb-rotate-byte')
        'sb-mpfr' = @('sb-gmp')
        'sb-queue' = @('sb-concurrency')
        'sb-simple-streams' = @('sb-posix', 'sb-bsd-sockets')
        'sb-cover' = @('sb-md5')
    }
    foreach ($name in $order) {
        $deps = if ($dependencies.ContainsKey($name)) { $dependencies[$name] } else { @() }
        Invoke-Contrib $name $deps
    }
    Build-Asdf
    Invoke-Contrib 'sb-grovel' @('asdf')
    $manualDependencies = @(
        'sb-aclrepl', 'sb-bsd-sockets', 'sb-cltl2', 'sb-concurrency', 'sb-cover',
        'sb-grovel', 'sb-introspect', 'sb-md5', 'sb-posix', 'sb-rotate-byte',
        'sb-queue', 'sb-sprof', 'sb-simd', 'sb-simple-streams'
    ) | Where-Object { $script:BuiltContribs -contains $_ }
    Invoke-Contrib 'sb-manual' $manualDependencies
}

Set-Location $script:Root
$requiredTools = @($script:CC, $script:Linker, 'ml64', 'nmake', 'dumpbin') | Select-Object -Unique
foreach ($tool in $requiredTools) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "MSVC build tool not found: $tool. Use an x64 Native Tools PowerShell."
    }
}
$hostCommand = Get-Command $script:XCHost -ErrorAction SilentlyContinue
if (-not $hostCommand) {
    throw "Bootstrap SBCL not found: $script:XCHost"
}
$hostCore = $null
if ($env:SBCL_HOME) {
    $hostCore = Join-Path $env:SBCL_HOME 'sbcl.core'
}
if ((-not $hostCore -or -not (Test-Path $hostCore)) -and $hostCommand.Source) {
    $hostCore = Join-Path (Split-Path $hostCommand.Source -Parent) 'sbcl.core'
}
if ($hostCore -and (Test-Path $hostCore)) {
    $script:XCHostCore = $hostCore
}
if (-not $Resume) {
    Set-BuildVersion
    Clear-NativeBuild
    Set-NativeConfiguration
    Invoke-HostLisp (Get-Content 'tools-for-build/canonicalize-whitespace.lisp' -Raw)
}
Build-NativeCore
Build-NativeContribs
$runtime = Join-Path $script:Root 'src/runtime/sbcl.exe'
$core = Join-Path $script:Root 'output/sbcl.core'
Invoke-Checked $runtime @('--core', $core, '--lose-on-corruption', '--noinform', '--no-sysinit',
    '--no-userinit', '--disable-debugger', '--eval',
    '(when (find-package "SB-INTERPRETER") (assert (eq *evaluator-mode* :interpret)))', '--quit')
$count = @(Get-ChildItem 'obj/sbcl-home/contrib' -Filter 'sb-*.fasl' -File).Count
Write-Output "The build seems to have finished successfully, including $count contributed modules."

param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Output
)

$ErrorActionPreference = 'Stop'
$object = "$Output.obj"
$definitions = "$Output.def"
$compilerName = if ($env:CC) { $env:CC } else { 'cl' }
$compiler = (Get-Command $compilerName -ErrorAction Stop).Source
& $compiler /nologo /std:c11 /c $Source /Fo$object
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
& powershell -NoProfile -ExecutionPolicy Bypass -File `
    (Join-Path $PSScriptRoot 'msvc-exports.ps1') -RuntimeDir . `
    -Output $definitions $object
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
$linkerName = if ($env:LD) { $env:LD } else { 'link' }
$candidate = if ($linkerName -match '\.exe$') { $linkerName } else { "$linkerName.exe" }
if (-not [IO.Path]::IsPathRooted($candidate)) {
    $candidate = Join-Path (Split-Path $compiler) $candidate
}
if (Test-Path $candidate) {
    $linker = $candidate
} else {
    $linker = (Get-Command $linkerName -ErrorAction Stop).Source
}
& $linker /NOLOGO /DLL /OUT:$Output /DEF:$definitions $object
$status = $LASTEXITCODE
Remove-Item -Force $object, $definitions -ErrorAction SilentlyContinue
exit $status

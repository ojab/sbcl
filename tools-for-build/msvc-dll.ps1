param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Output
)

$ErrorActionPreference = 'Stop'
$object = "$Output.obj"
$definitions = "$Output.def"
$compiler = (Get-Command cl -ErrorAction Stop).Source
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
$linker = Join-Path (Split-Path $compiler) 'link.exe'
& $linker /NOLOGO /DLL /OUT:$Output /DEF:$definitions $object
$status = $LASTEXITCODE
Remove-Item -Force $object, $definitions -ErrorAction SilentlyContinue
exit $status

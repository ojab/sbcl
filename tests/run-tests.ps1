param(
    [string]$Runtime = "$PSScriptRoot/../src/runtime/sbcl.exe",
    [string]$Core = "$PSScriptRoot/../output/sbcl.core",
    [string]$SbclHome = "$PSScriptRoot/../obj/sbcl-home",
    [string]$EvaluatorMode,
    [string[]]$TestFiles = @(),
    [switch]$Slow,
    [switch]$ReportSkippedTests,
    [switch]$NoColor,
    [switch]$BreakOnFailure
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:SBCL_HOME = $SbclHome
$arguments = @(
    '--core', $Core, '--lose-on-corruption', '--noinform', '--no-sysinit',
    '--no-userinit', '--disable-debugger',
    '--eval', '(with-compilation-unit () (load "run-tests.lisp"))',
    '--eval', '(run-tests::run-all)'
)
if ($EvaluatorMode) { $arguments += '--evaluator-mode', $EvaluatorMode }
if ($Slow) { $arguments += '--slow' }
if ($ReportSkippedTests) { $arguments += '--report-skipped-tests' }
if ($NoColor) { $arguments += '--no-color' }
if ($BreakOnFailure) { $arguments += '--break-on-failure' }
if (-not $TestFiles) {
    $TestFiles = Get-ChildItem -File '*.pure.lisp', '*.pure-cload.lisp',
        '*.impure.lisp', '*.impure-cload.lisp' |
        ForEach-Object { $_.Name }
}
$arguments += $TestFiles
$nativeArguments = @($arguments | ForEach-Object { $_ -replace '"', '\"' })
$testDirectory = Join-Path ([IO.Path]::GetTempPath()) "sbcl-tests-$PID"
New-Item -ItemType Directory -Path $testDirectory -Force | Out-Null
$env:TEST_DIRECTORY = $testDirectory
try {
    & $Runtime @nativeArguments
    $status = $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $testDirectory -Recurse -Force -ErrorAction SilentlyContinue
}
if ($status -ne 104) {
    exit $status
}
exit 0

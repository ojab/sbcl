param(
    [Parameter(Mandatory = $true)][string]$RuntimeDir,
    [Parameter(Mandatory = $true)][string]$Output,
    [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)][string[]]$Objects,
    [switch]$RuntimeExports
)

$ErrorActionPreference = 'Stop'
$symbols = @{}
$dump = & dumpbin /NOLOGO /SYMBOLS $Objects
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin failed with exit code $LASTEXITCODE"
}
foreach ($line in $dump) {
    if ($line -match '\bSECT[0-9A-Fa-f]+\b.*\bExternal\s+\|\s+([^\s]+)\s*$') {
        $symbols[$matches[1]] = $true
    } elseif ($line -match '^[0-9A-Fa-f]+\s+([0-9A-Fa-f]+)\s+UNDEF\b.*\bExternal\s+\|\s+([^\s]+)\s*$' -and
              [Convert]::ToInt64($matches[1], 16) -ne 0) {
        $symbols[$matches[2]] = $true
    }
}
if ($RuntimeExports) {
  foreach ($name in 'mswin64.def', 'mswin.def') {
    foreach ($line in Get-Content (Join-Path $RuntimeDir $name)) {
        $symbol = $line.Trim()
        if ($symbol -and $symbol -ne 'EXPORTS') {
            $symbols[$symbol] = $true
        }
    }
  }
  $crt = @(
      '_access', '_close', '_get_osfhandle', '_getpid', '_open_osfhandle', '_unlink',
      'acos', 'acosh', 'asin', 'asinh', 'atan', 'atan2', 'atanh',
      'cos', 'cosh', 'exit', '_exit', 'exp', 'fclose', 'free', 'hypot', 'log', 'log10',
      'malloc', 'memcmp', 'memcpy', 'memmove', 'pow', 'sin', 'sinh',
      'strlen', 'tan', 'tanh', 'tmpfile'
  )
  foreach ($name in $crt) {
      $symbols["$name=ucrtbase.$name"] = $true
  }
}
@('EXPORTS') + @($symbols.Keys | Sort-Object) |
    Set-Content -Path $Output -Encoding ascii

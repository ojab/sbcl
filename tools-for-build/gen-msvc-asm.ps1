param(
    [Parameter(Mandatory = $true)][string]$RuntimeDir,
    [Parameter(Mandatory = $true)][string]$Output
)

$ErrorActionPreference = 'Stop'
$definitions = @{}
foreach ($name in 'sbcl.h', 'closure.h', 'static-symbols.h', 'thread.h') {
    foreach ($line in Get-Content (Join-Path $RuntimeDir "genesis/$name")) {
        if ($line -match '^#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^/\s]+)') {
            $definitions[$matches[1]] = $matches[2]
        }
    }
}

$names = @(
    'N_WORD_BYTES',
    'THREAD_CONTROL_STACK_START_OFFSET',
    'THREAD_CONTROL_STACK_END_OFFSET',
    'N_FIXNUM_TAG_BITS',
    'NIL_CARDTABLE_DISP',
    'CLOSURE_FUN_OFFSET',
    'ENTER_ALIEN_CALLBACK_fname_index',
    'trap_FunEndBreakpoint',
    'trap_PendingInterrupt',
    'trap_GlobalSafepoint',
    'trap_CspSafepoint'
)
$result = foreach ($name in $names) {
    if (-not $definitions.ContainsKey($name)) {
        throw "Missing MASM constant $name"
    }
    $value = $definitions[$name] -replace '^\$', ''
    $value = [regex]::Replace($value, '^0x([0-9A-Fa-f]+)$', '$1h')
    "$name EQU $value"
}
$result += 'THREAD_SAVED_CSP_OFFSET EQU -N_WORD_BYTES'
$result | Set-Content -Path $Output -Encoding ascii

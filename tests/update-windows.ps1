#requires -Version 7.2
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$scratch = Join-Path ([IO.Path]::GetTempPath()) ("mcp-delivery-" + [guid]::NewGuid().ToString('N'))
$project = Join-Path $scratch 'project'
$buildDir = Join-Path $scratch 'build'
$fixture = Join-Path $buildDir 'fixture.exe'
$installed = Join-Path $project 'mcp-local-rust.exe'
$manifest = Join-Path $project 'SHA256SUMS.json'
$originalTarget = $env:CARGO_TARGET_DIR
$originalLocal = $env:LOCALAPPDATA

# Emulate Cargo's artifact notification. The real packager checks a synthetic PE header.
function cargo {
    if (($args -join ' ') -notlike 'build --locked --release --target-dir * --message-format=json-render-diagnostics') {
        throw "Unexpected Cargo arguments: $args"
    }
    $global:LASTEXITCODE = 0
    @{reason='compiler-artifact'; target=@{name='mcp-local-rust'}; executable=$fixture} |
        ConvertTo-Json -Depth 3 -Compress
}

function Assert-Refused([string]$Expected) {
    try {
        & "$project/Update-Windows.ps1" | Out-Null
        throw 'Unexpected successful update'
    } catch {
        if ($_.Exception.Message -notmatch $Expected) { throw }
    }
    if ([IO.File]::ReadAllText($installed) -ne 'old') { throw 'Previous EXE was lost' }
    Write-Output "Rejected: $Expected"
}

New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    New-Item -ItemType Directory -Path "$project/vendor", $buildDir, "$scratch/local/MCP-Local-Rust" | Out-Null
    foreach ($file in 'Update-Windows.ps1','Package-Windows.ps1','Cargo.toml','Cargo.lock','README.md',
             'LICENSE','NOTICE','THIRD-PARTY-LICENSES.txt','vendor/tunnel-client-windows-x64.json') {
        Copy-Item -LiteralPath "$repo/$file" -Destination "$project/$file"
    }
    $env:LOCALAPPDATA = "$scratch/local"
    $settings = "$scratch/local/MCP-Local-Rust/settings.json"
    [IO.File]::WriteAllText($settings, 'unchanged')
    [IO.File]::WriteAllText($installed, 'old')
    $env:CARGO_TARGET_DIR = "$project/target"
    Assert-Refused 'outside this repository'
    $env:CARGO_TARGET_DIR = $buildDir
    $pe = [byte[]]::new(512)
    $pe[0], $pe[1] = 0x4d, 0x5a
    $pe[0x3c] = 64
    $pe[64], $pe[65] = 0x50, 0x45
    $pe[84] = 240
    $pe[86] = 2
    $pe[88], $pe[89] = 0x0b, 2
    [IO.File]::WriteAllBytes($fixture, $pe)
    Assert-Refused 'x64 Windows'
    $pe[68], $pe[69] = 0x64, 0x86
    [IO.File]::WriteAllBytes($fixture, $pe)
    Add-Content -LiteralPath "$project/Cargo.toml" -Value '# changed dependency manifest'
    Assert-Refused 'Update THIRD-PARTY-LICENSES'
    Copy-Item -LiteralPath "$repo/Cargo.toml" -Destination "$project/Cargo.toml" -Force
    New-Item -ItemType Directory -Path $manifest | Out-Null
    Assert-Refused 'Move'
    Remove-Item -LiteralPath $manifest
    & "$project/Update-Windows.ps1" | Out-Null
    $hashes = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json -AsHashtable
    $digest = (Get-FileHash -LiteralPath $fixture).Hash
    if ((Get-FileHash -LiteralPath $installed).Hash -ne $digest -or $hashes['mcp-local-rust.exe'].sha256 -ne $digest) {
        throw 'Installed EXE or manifest differs from the build'
    }
    if ([IO.File]::ReadAllText($settings) -ne 'unchanged') { throw 'Settings changed' }
    if (Get-ChildItem -LiteralPath "$project/target" -Force) { throw 'Staging files left behind' }
    Write-Output 'Verified root deployment, manifest and preserved settings'
} finally {
    $env:CARGO_TARGET_DIR = $originalTarget
    $env:LOCALAPPDATA = $originalLocal
    if ((Resolve-Path -LiteralPath $scratch).Path -eq $scratch) {
        Remove-Item -LiteralPath $scratch -Recurse -Force
    }
}

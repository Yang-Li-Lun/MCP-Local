#requires -Version 7.2
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$build = $env:CARGO_TARGET_DIR ?? (Join-Path ([IO.Path]::GetTempPath()) 'mcp-local-rust-build')
$build = [IO.Path]::GetFullPath($build, $PWD.Path)
if (($build + '\').StartsWith("$PSScriptRoot\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CARGO_TARGET_DIR must be outside this repository.'
}
$name = 'mcp-local-rust.exe'
$executable = Join-Path $PSScriptRoot $name
$manifest = Join-Path $PSScriptRoot 'SHA256SUMS.json'
$stage = Join-Path $PSScriptRoot 'target'
$id = [guid]::NewGuid().ToString('N')
$package = Join-Path $build "$id.zip"
$candidate = Join-Path $stage "$id.new"
$previous = Join-Path $stage "$id.in-use"
$checksums = Join-Path $stage "$id.json"

Push-Location -LiteralPath $PSScriptRoot
try {
    $artifacts = cargo build --locked --release --target-dir $build --message-format=json-render-diagnostics |
        ConvertFrom-Json | Where-Object {
            $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'mcp-local-rust' -and $_.executable
        }
    if ($LASTEXITCODE) { throw 'Release build failed.' }
    if (@($artifacts).Count -ne 1) { throw 'Expected one MCP-Local executable.' }
    $built = $artifacts.executable
    & ./Package-Windows.ps1 -Executable $built -OutputZip $package | Out-Null

    $directory = [IO.Directory]::CreateDirectory($stage)
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'The staging directory must be an ordinary directory.'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($name), $candidate)
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('SHA256SUMS.json'), $checksums)
    } finally { $zip.Dispose() }
    $hashes = Get-Content -LiteralPath $checksums -Raw | ConvertFrom-Json -AsHashtable
    $vendor = Get-Content -LiteralPath ./vendor/tunnel-client-windows-x64.json -Raw | ConvertFrom-Json -AsHashtable
    foreach ($file in $vendor.files.Keys) {
        $path = "third_party/tunnel-client/$file"
        if (Test-Path -LiteralPath $path -PathType Leaf) { $hashes[$path] = $vendor.files[$file] }
    }
    foreach ($file in $hashes.Keys) {
        $path = if ($file -eq $name) { $candidate } else { $file }
        if ((Get-FileHash -LiteralPath $path).Hash -ne $hashes[$file].sha256) {
            throw "Release checksum mismatch: $file"
        }
    }
    $hashes | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $checksums -Encoding utf8NoBOM

    # Windows permits renaming a running image while its existing processes keep using it.
    $lock = [IO.FileStream]::new(
        (Join-Path $stage 'update.lock'), 'OpenOrCreate', 'ReadWrite', 'None', 4096,
        [IO.FileOptions]::DeleteOnClose
    )
    try {
        if ([IO.File]::Exists($executable)) { [IO.File]::Move($executable, $previous) }
        try {
            [IO.File]::Move($candidate, $executable)
            try { [IO.File]::Move($checksums, $manifest, $true) }
            catch {
                [IO.File]::Move($executable, $candidate)
                throw
            }
        } catch {
            if ([IO.File]::Exists($previous)) { [IO.File]::Move($previous, $executable) }
            throw
        }
        try { [IO.File]::Delete($previous) }
        catch { Write-Warning "Previous image still in use: $previous" }
        Get-FileHash -LiteralPath $executable
    } finally { $lock.Dispose() }
} finally {
    Pop-Location
    foreach ($path in $package, $candidate, $checksums) {
        if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
}

param([Parameter(Mandatory = $true)][string]$EvidenceDir)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Manual, unpublished source/link experiment. A matching Cargo graph or PE
# import table cannot establish which Rust/C objects entered the npm binary.
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../../../../..')).Path
if (-not [IO.Path]::IsPathFullyQualified($EvidenceDir)) {
  throw 'EvidenceDir must be absolute'
}
$evidence = [IO.Path]::GetFullPath($EvidenceDir)
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$shortRoot = "C:\psl-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
if (-not $env:GITHUB_RUN_ID -or -not $env:GITHUB_RUN_ATTEMPT -or
    (Test-Path -LiteralPath $shortRoot)) {
  throw 'Expected a fresh hosted-run build directory'
}
New-Item -ItemType Directory -Path $shortRoot | Out-Null

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
  & $Program @Arguments
  if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}
function Invoke-Captured([string]$Program, [string[]]$Arguments, [string]$Output) {
  & $Program @Arguments *> $Output
  if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE; see $Output" }
}

$published = Join-Path $root 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node'
Invoke-Checked node.exe @((Join-Path $root 'apps/client/windows/scripts/verify-friends-signal-provenance.mjs'), $published)
$publishedHash = (Get-FileHash -LiteralPath $published -Algorithm SHA256).Hash.ToLowerInvariant()

$archive = Join-Path $shortRoot 'source.tar.gz'
Invoke-WebRequest -Uri 'https://api.github.com/repos/signalapp/libsignal/tarball/68ba4f58a6c41553ac31c955d34d961b181e062b' `
  -Headers @{ 'User-Agent' = 'PawTalk-Signal-link-inventory' } -OutFile $archive
$archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($archiveHash -ne '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec') {
  throw 'Pinned libsignal source archive differs'
}
$prefix = 'signalapp-libsignal-68ba4f5'
$source = Join-Path $shortRoot $prefix
# Windows tar cannot materialize these three upstream test-only symlinks.
# A build requiring one of them must fail, rather than silently substitute it.
Invoke-Checked tar.exe @('-xzf', $archive, '-C', $shortRoot,
  "--exclude=$prefix/rust/keytrans/res/chat_response_valid_at.in",
  "--exclude=$prefix/rust/keytrans/res/chat_search_response.dat",
  "--exclude=$prefix/rust/protocol/cross-version-testing/.rustfmt.toml",
  "$prefix/Cargo.lock", "$prefix/Cargo.toml", "$prefix/rust-toolchain",
  "$prefix/.cargo", "$prefix/rust")
if (-not (Test-Path -LiteralPath (Join-Path $source 'rust/bridge/node/Cargo.toml')) -or
    (Get-Content (Join-Path $source 'rust-toolchain') -Raw).Trim() -ne '1.98.1') {
  throw 'Pinned libsignal source layout or toolchain differs'
}
$lockHash = (Get-FileHash -LiteralPath (Join-Path $source 'Cargo.lock') -Algorithm SHA256).Hash.ToLowerInvariant()
if ($lockHash -ne '35f478680160a77797766dc60c1c277ab4b1e959014a6e3774503e936c4bff63') {
  throw 'Pinned libsignal Cargo.lock differs'
}

Invoke-Captured rustc.exe @('--version', '--verbose') (Join-Path $evidence 'rustc.txt')
Invoke-Captured cargo.exe @('--version') (Join-Path $evidence 'cargo.txt')
Invoke-Captured cl.exe @('/?') (Join-Path $evidence 'msvc.txt')
Invoke-Captured nasm.exe @('-v') (Join-Path $evidence 'nasm.txt')
Invoke-Captured protoc.exe @('--version') (Join-Path $evidence 'protoc.txt')

Push-Location $source
try {
  Invoke-Captured cargo.exe @('fetch', '--locked') (Join-Path $evidence 'cargo-fetch.txt')
  Invoke-Captured cargo.exe @('tree', '--locked', '--target', 'x86_64-pc-windows-msvc',
    '-p', 'libsignal-node', '-e', 'features') (Join-Path $evidence 'cargo-features.txt')
  Invoke-Captured cargo.exe @('tree', '--locked', '--target', 'x86_64-pc-windows-msvc',
    '-p', 'libsignal-node', '-e', 'normal,build') (Join-Path $evidence 'cargo-packages.txt')

  $env:CARGO_TARGET_DIR = Join-Path $shortRoot 'target'
  $env:CARGO_PROFILE_RELEASE_DEBUG = '1'
  $env:CARGO_PROFILE_RELEASE_LTO = 'fat'
  $env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = '1'
  $env:CARGO_PROFILE_RELEASE_SPLIT_DEBUGINFO = 'packed'
  $env:CMAKE_ARGS = '-DCMAKE_SYSTEM_NAME='
  $env:RUSTFLAGS = '--cfg aes_armv8 --cfg tokio_unstable -C target-feature=+crt-static -C link-arg=/MAP -C link-arg=/VERBOSE:LIB'
  Invoke-Captured cargo.exe @('build', '--locked', '--target', 'x86_64-pc-windows-msvc',
    '-p', 'libsignal-node', '--features', 'log/release_max_level_info', '--release', '-vv') `
    (Join-Path $evidence 'cargo-link.txt')
} finally { Pop-Location }

$binary = Join-Path $env:CARGO_TARGET_DIR 'x86_64-pc-windows-msvc/release/signal_node.dll'
if (-not (Test-Path -LiteralPath $binary)) { throw 'Rebuilt Signal DLL is missing' }
$maps = @(Get-ChildItem -LiteralPath $env:CARGO_TARGET_DIR -Recurse -Filter '*signal_node*.map' -File)
if ($maps.Count -ne 1 -or $maps[0].Length -eq 0) {
  throw "Expected one nonempty final Signal linker map, found $($maps.Count)"
}
Copy-Item -LiteralPath $maps[0].FullName -Destination (Join-Path $evidence 'signal_node.map')
Invoke-Captured dumpbin.exe @('/dependents', $binary) (Join-Path $evidence 'rebuilt-pe-dependents.txt')

$rebuiltHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
$result = [ordered]@{
  scope = 'independent Windows libsignal-node source/link experiment'
  sourceCommit = '68ba4f58a6c41553ac31c955d34d961b181e062b'
  sourceArchiveSha256 = $archiveHash
  cargoLockSha256 = $lockHash
  publishedNpmNodeSha256 = $publishedHash
  rebuiltDllSha256 = $rebuiltHash
  exactByteMatch = ($rebuiltHash -eq $publishedHash)
  conclusion = $(if ($rebuiltHash -eq $publishedHash) {
    'EXACT_BYTE_MATCH_REQUIRES_INDEPENDENT_REVIEW'
  } else {
    'INDEPENDENT_REBUILD_ONLY_NOT_PUBLISHED_LINK_PROOF'
  })
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $evidence 'result.json') -Encoding utf8
Write-Output "Signal link experiment: $($result.conclusion)"

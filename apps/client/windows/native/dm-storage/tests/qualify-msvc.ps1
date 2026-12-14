param([Parameter(Mandatory = $true)][string]$WorkRoot, [switch]$VerifySourcesOnly)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $VerifySourcesOnly -and (-not (Get-Command cl.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command nmake.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command perl.exe -ErrorAction SilentlyContinue))) {
  throw 'MSVC, nmake and Perl are required in the current x64 developer environment'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../../../../..')).Path
if (-not [IO.Path]::IsPathFullyQualified($WorkRoot) -or $WorkRoot -match '\s') {
  throw 'Use an absolute, whitespace-free disposable work directory'
}
$work = [IO.Path]::GetFullPath($WorkRoot)
New-Item -ItemType Directory -Force -Path $work | Out-Null

function Download-Checked([string]$Url, [string]$File, [string]$Digest) {
  if (-not (Test-Path -LiteralPath $File)) {
    Invoke-WebRequest -Uri $Url -Headers @{ 'User-Agent' = 'PawTalk-native-qualification' } -OutFile $File
  }
  $actual = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $Digest) { throw "Source digest mismatch: $File" }
}
function Invoke-Checked([string]$Program, [string[]]$Arguments) {
  & $Program @Arguments
  if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}
function Assert-SameBytes([string]$Upstream, [string]$Retained) {
  if (-not (Test-Path -LiteralPath $Upstream) -or -not (Test-Path -LiteralPath $Retained)) {
    throw "Missing Friends source or notice: $Upstream / $Retained"
  }
  $sourceHash = (Get-FileHash -LiteralPath $Upstream -Algorithm SHA256).Hash.ToLowerInvariant()
  $noticeHash = (Get-FileHash -LiteralPath $Retained -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($sourceHash -ne $noticeHash) { throw "Friends upstream notice differs from retained bytes: $Retained" }
  Write-Output "Verified Friends notice $([IO.Path]::GetFileName($Retained)): $sourceHash"
}

$opensslArchive = Join-Path $work 'openssl-3.5.9.tar.gz'
$sqlcipherArchive = Join-Path $work 'sqlcipher-v4.20.0-api.tar.gz'
$signalArchive = Join-Path $work 'libsignal-v0.108.7-api.tar.gz'
Download-Checked 'https://www.openssl.org/source/openssl-3.5.9.tar.gz' $opensslArchive '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a'
Download-Checked 'https://api.github.com/repos/sqlcipher/sqlcipher/tarball/355d4db92d3404e71faa8088d071a71d767807f4' $sqlcipherArchive '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d'
Download-Checked 'https://api.github.com/repos/signalapp/libsignal/tarball/68ba4f58a6c41553ac31c955d34d961b181e062b' $signalArchive '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec'

$sources = Join-Path $work 'sources'
New-Item -ItemType Directory -Force -Path $sources | Out-Null
Invoke-Checked tar.exe @('-xzf', $opensslArchive, '-C', $sources)
Invoke-Checked tar.exe @('-xzf', $sqlcipherArchive, '-C', $sources)
Invoke-Checked tar.exe @('-xzf', $signalArchive, '-C', $sources,
  'signalapp-libsignal-68ba4f5/LICENSE', 'signalapp-libsignal-68ba4f5/Cargo.lock',
  'signalapp-libsignal-68ba4f5/node/build_node_bridge.py',
  'signalapp-libsignal-68ba4f5/bin/build_helpers.py')
$openssl = Join-Path $sources 'openssl-3.5.9'
$sqlcipher = Join-Path $sources 'sqlcipher-sqlcipher-355d4db'
$signal = Join-Path $sources 'signalapp-libsignal-68ba4f5'
if (-not (Test-Path -LiteralPath (Join-Path $openssl 'Configure')) -or
    -not (Test-Path -LiteralPath (Join-Path $sqlcipher 'Makefile.msc'))) {
  throw 'Pinned source archive layout differs from the qualified tree'
}
Assert-SameBytes (Join-Path $openssl 'LICENSE.txt') (Join-Path $root 'licenses/OpenSSL.APACHE2.txt')
Assert-SameBytes (Join-Path $sqlcipher 'LICENSE.txt') (Join-Path $root 'licenses/SQLCipher.BSD.txt')
Assert-SameBytes (Join-Path $signal 'LICENSE') (Join-Path $root 'licenses/signalapp__libsignal-client.txt')
$signalSourceDigests = @{
  'Cargo.lock' = 'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326'
  'node/build_node_bridge.py' = 'd27016ff838ed6e752cc1a7e4deea9b52d5efb837caa8ed399e1a5e7b50e706d'
  'bin/build_helpers.py' = '0818b7121240dcc6b29178c43cbf4019670bfba322e1fdaf855287da1d24f334'
}
foreach ($entry in $signalSourceDigests.GetEnumerator()) {
  $actual = (Get-FileHash -LiteralPath (Join-Path $signal $entry.Key) -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $entry.Value) { throw "Pinned libsignal source file differs: $($entry.Key)" }
}
Assert-SameBytes (Join-Path $root 'node_modules/@signalapp/libsignal-client/dist/acknowledgments.md') `
  (Join-Path $root 'licenses/libsignal-client-acknowledgments.md')
$lock = Get-Content (Join-Path $root 'package-lock.json') -Raw | ConvertFrom-Json -AsHashtable
$signalIntegrity = @{
  'libsignal-client' = 'sha512-MMpZQi0shs7xEdMOgFjyJDDJZKxilE5S27RdRbT0QCxstbgScLj3l4k4bTFB+u3JKwLH/MI949DV7MyWP2TiYQ=='
  'libsignal-client-win32' = 'sha512-NiT+b41kBb7D8V/mRWaoKD+KZk8MSdE7Lt16ovWs16//Xmv2C8kJbRig3yaCfj2qar/PzE+UEnYUpBzHCu+Saw=='
}
foreach ($name in @('libsignal-client', 'libsignal-client-win32')) {
  $record = $lock.packages["node_modules/@signalapp/$name"]
  $manifest = Get-Content (Join-Path $root "node_modules/@signalapp/$name/package.json") -Raw | ConvertFrom-Json
  if ($record.version -ne '0.108.7' -or $manifest.version -ne $record.version -or
      $manifest.name -ne "@signalapp/$name" -or $manifest.license -ne 'AGPL-3.0-only' -or
      $record.integrity -ne $signalIntegrity[$name] -or
      ($record.ContainsKey('dev') -and $record['dev'] -eq $true) -or
      $record.license -ne 'AGPL-3.0-only' -or
      $record.resolved -ne "https://registry.npmjs.org/@signalapp/$name/-/$name-0.108.7.tgz") {
    throw "Pinned libsignal npm package differs from reviewed source: $name"
  }
}
Write-Output 'Verified pinned Friends source archives, npm manifests and retained notices'
$signalNative = Join-Path $root 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node'
Invoke-Checked node.exe @((Join-Path $root 'apps/client/windows/scripts/verify-friends-signal-provenance.mjs'), $signalNative)
if ($VerifySourcesOnly) { return }

$install = Join-Path $work 'openssl-install'
Push-Location $openssl
try {
  # Windows 2022 runners do not provide NASM. Keep both runner builds identical.
  Invoke-Checked perl.exe @('Configure', 'VC-WIN64A', 'no-shared', 'no-asm', 'no-tests', "--prefix=$install", "--openssldir=$install")
  Invoke-Checked nmake.exe @('build_libs')
  Invoke-Checked nmake.exe @('install_dev')
} finally { Pop-Location }
$crypto = Join-Path $install 'lib/libcrypto.lib'
if (-not (Test-Path -LiteralPath $crypto)) { throw 'Static OpenSSL libcrypto.lib was not installed' }

$flags = @(
  '-DSQLITE_HAS_CODEC', '-DSQLITE_EXTRA_INIT=sqlcipher_extra_init',
  '-DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown', '-DSQLCIPHER_CRYPTO_OPENSSL=1',
  '-DSQLITE_THREADSAFE=1', '-DSQLITE_TEMP_STORE=3', '-DSQLITE_STMTJRNL_SPILL=-1',
  '-DSQLITE_ENABLE_FTS5', '-DSQLITE_OMIT_LOAD_EXTENSION', '-DSQLITE_DQS=0',
  "-I$(Join-Path $install 'include')"
) -join ' '
Push-Location $sqlcipher
try {
  # OpenSSL's no-shared MSVC build uses /MT; keep SQLCipher on that CRT as well.
  Invoke-Checked nmake.exe @('/f', 'Makefile.msc', 'NO_TCL=1', "OPTS=$flags", 'libsqlite3.lib')
} finally { Pop-Location }
$sqliteLibrary = Join-Path $sqlcipher 'libsqlite3.lib'
if (-not (Test-Path -LiteralPath $sqliteLibrary) -or
    -not (Test-Path -LiteralPath (Join-Path $sqlcipher 'sqlite3.h'))) {
  throw 'MSVC SQLCipher library and generated header are required'
}

$version = (Get-Content (Join-Path $root 'package.json') -Raw | ConvertFrom-Json).devDependencies.electron
$addon = Join-Path $root 'apps/client/windows/native/dm-storage'
Push-Location $root
try {
  Invoke-Checked node.exe @(
    'node_modules/node-gyp/bin/node-gyp.js', 'rebuild', "--directory=$addon",
    "--target=$version", '--arch=x64', '--dist-url=https://electronjs.org/headers',
    "--sqlcipher_include_dir=$sqlcipher", "--sqlcipher_library=$sqliteLibrary",
    "--sqlcipher_crypto_library=$crypto"
  )
  Invoke-Checked node.exe @('apps/client/windows/scripts/dm-storage-msvc-smoke.cjs')
} finally { Pop-Location }

$binary = Join-Path $addon 'build/Release/pawtalk_dm_storage.node'
$dependencies = & dumpbin.exe /dependents $binary
if ($LASTEXITCODE -ne 0) { throw 'dumpbin dependency inspection failed' }
$dependencies | Write-Output
if (($dependencies -join "`n") -match '(?im)^\s*(?:sqlite3|libcrypto(?:-3-x64)?|libssl(?:-3-x64)?)\.dll\s*$') {
  throw 'Storage addon unexpectedly depends on an external SQLCipher/OpenSSL DLL'
}
$binaryHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
$receipt = [ordered]@{
  scope = 'official MSVC SQLCipher/OpenSSL Electron addon'
  githubRunId = $env:GITHUB_RUN_ID
  githubRunAttempt = $env:GITHUB_RUN_ATTEMPT
  githubHeadSha = $env:GITHUB_SHA
  sqlcipherVersion = '4.20.0'
  opensslVersion = '3.5.9'
  electronVersion = $version
  sqlcipherArchiveSha256 = '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d'
  opensslArchiveSha256 = '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a'
  addonSha256 = $binaryHash
  result = 'SQLCIPHER_OPENSSL_ADDON_QUALIFIED'
}
$receipt | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $work 'qualification-result.json') -Encoding utf8
Write-Output "PASS official MSVC SQLCipher/OpenSSL Electron addon: $binaryHash"

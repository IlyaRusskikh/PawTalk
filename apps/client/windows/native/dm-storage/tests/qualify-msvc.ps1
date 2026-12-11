param([Parameter(Mandatory = $true)][string]$WorkRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command nmake.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command perl.exe -ErrorAction SilentlyContinue)) {
  throw 'MSVC, nmake and Perl are required in the current x64 developer environment'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../../../../..')).Path
$work = [IO.Path]::GetFullPath($WorkRoot)
if (-not [IO.Path]::IsPathFullyQualified($work) -or $work -match '\s') {
  throw 'Use an absolute, whitespace-free disposable work directory'
}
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

$opensslArchive = Join-Path $work 'openssl-3.5.9.tar.gz'
$sqlcipherArchive = Join-Path $work 'sqlcipher-v4.20.0-api.tar.gz'
Download-Checked 'https://www.openssl.org/source/openssl-3.5.9.tar.gz' $opensslArchive '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a'
Download-Checked 'https://api.github.com/repos/sqlcipher/sqlcipher/tarball/355d4db92d3404e71faa8088d071a71d767807f4' $sqlcipherArchive '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d'

$sources = Join-Path $work 'sources'
New-Item -ItemType Directory -Force -Path $sources | Out-Null
Invoke-Checked tar.exe @('-xzf', $opensslArchive, '-C', $sources)
Invoke-Checked tar.exe @('-xzf', $sqlcipherArchive, '-C', $sources)
$openssl = Join-Path $sources 'openssl-3.5.9'
$sqlcipher = Join-Path $sources 'sqlcipher-sqlcipher-355d4db'
if (-not (Test-Path -LiteralPath (Join-Path $openssl 'Configure')) -or
    -not (Test-Path -LiteralPath (Join-Path $sqlcipher 'Makefile.msc'))) {
  throw 'Pinned source archive layout differs from the qualified tree'
}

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
  # This upstream makefile unconditionally excludes msvcrt for its build tools.
  # Its /MD path needs the normal CRT while generating the amalgamation.
  Invoke-Checked nmake.exe @('/f', 'Makefile.msc', 'USE_CRT_DLL=1', 'NO_TCL=1', 'LDFLAGS=', "OPTS=$flags", 'libsqlite3.lib')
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
Write-Output "PASS official MSVC SQLCipher/OpenSSL Electron addon: $(Get-FileHash $binary -Algorithm SHA256 | Select-Object -ExpandProperty Hash)"

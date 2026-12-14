param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($env:GITHUB_ACTIONS -cne 'true' -or $env:CI -cne 'true' -or
    $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or
    $env:PAWTALK_EAR14_INSTALLED_QA -cne '1' -or
    $env:RUNNER_OS -cne 'Windows' -or [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
  throw 'EAR-14 NSIS transitions require the disposable hosted Windows manual job'
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command nmake.exe -ErrorAction SilentlyContinue) -or
    -not (Get-Command perl.exe -ErrorAction SilentlyContinue)) {
  throw 'MSVC, nmake and Perl are required for source-built fixture addons'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '../../../..')).Path
$oldSource = '3e570f84f1532d42441213b5c67b7795c58d6080'
$transition = '74193e155e0f845cce527251b9b3191f4e920273'
$currentSource = (& git -C $root rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $currentSource -cne $env:GITHUB_SHA) { throw 'New source does not match the hosted checkout' }
& git -C $root merge-base --is-ancestor $oldSource $transition
if ($LASTEXITCODE -ne 0) { throw 'Pinned legacy source is not before the DPAPI transition' }
& git -C $root merge-base --is-ancestor $transition $currentSource
if ($LASTEXITCODE -ne 0) { throw 'New source does not contain the DPAPI transition' }

$runnerTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
$work = [IO.Path]::GetFullPath((Join-Path $runnerTemp "pawtalk-ear14-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"))
if (-not $work.StartsWith($runnerTemp.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $work -match '\s') { throw 'Unsafe or whitespace-containing EAR-14 work path' }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$oldRoot = Join-Path $work 'old-source'
$nativeWork = Join-Path $work 'native'
New-Item -ItemType Directory -Force -Path $oldRoot | Out-Null

function Invoke-Checked([string]$program, [string[]]$arguments, [string]$directory) {
  Push-Location $directory
  try {
    & $program @arguments
    if ($LASTEXITCODE -ne 0) { throw "$program failed with exit code $LASTEXITCODE" }
  } finally { Pop-Location }
}
function Hash([string]$file) {
  if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing fixture file: $file" }
  return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Write-Fixture([string]$source, [string]$buildRoot, [string]$output,
    [bool]$direct, [string]$destination) {
  $version = (Get-Content (Join-Path $buildRoot 'apps/client/windows/package.json') -Raw | ConvertFrom-Json).version
  $installer = Join-Path $output "PawTalk Setup $version.exe"
  $unpacked = Join-Path $output 'win-unpacked'
  $files = [ordered]@{
    'PawTalk.exe' = Hash (Join-Path $unpacked 'PawTalk.exe')
    'resources/app.asar' = Hash (Join-Path $unpacked 'resources/app.asar')
    'resources/pawtalk.node' = Hash (Join-Path $unpacked 'resources/pawtalk.node')
    'resources/pawtalk_dm_storage.node' = Hash (Join-Path $unpacked 'resources/pawtalk_dm_storage.node')
  }
  if ($direct) {
    $files['resources/pawtalk_friends_dpapi.node'] = Hash (Join-Path $unpacked 'resources/pawtalk_friends_dpapi.node')
  }
  $manifest = [ordered]@{
    schema = 1
    direct = $direct
    sourceHead = $source
    installer = $installer
    installerSha256 = Hash $installer
    installedFiles = $files
  }
  $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $destination -Encoding utf8
  return Hash $destination
}

# The old source has no ordinary storage addon packaging. Build that exact C
# source against the pinned SQLCipher/OpenSSL libraries, then package it as an
# explicit legacy QA fixture. No binary from the new Client substitutes for it.
$archive = Join-Path $work 'old-source.tar'
Invoke-Checked git.exe @('-C', $root, 'archive', '--format=tar', '-o', $archive, $oldSource) $root
Invoke-Checked tar.exe @('-xf', $archive, '-C', $oldRoot) $root
Invoke-Checked npm.cmd @('ci') $root
Invoke-Checked node.exe @('apps/client/windows/scripts/install-electron.mjs') $root
Invoke-Checked npm.cmd @('run', 'native:build') $root
$electronVersion = (Get-Content (Join-Path $root 'package.json') -Raw | ConvertFrom-Json).devDependencies.electron
$oldElectronVersion = (Get-Content (Join-Path $oldRoot 'package.json') -Raw | ConvertFrom-Json).devDependencies.electron
if ($oldElectronVersion -cne $electronVersion) { throw 'EAR-14 fixtures target different Electron ABIs' }
Invoke-Checked node.exe @('node_modules/node-gyp/bin/node-gyp.js', 'rebuild',
  '--directory=apps/client/windows/native/friends-protection', "--target=$electronVersion",
  '--arch=x64', '--dist-url=https://electronjs.org/headers') $root
Invoke-Checked node.exe @('apps/client/windows/scripts/friends-dpapi-msvc-smoke.cjs') $root
Invoke-Checked pwsh.exe @('-NoProfile', '-File', 'apps/client/windows/native/dm-storage/tests/qualify-msvc.ps1',
  '-WorkRoot', $nativeWork) $root

$sqlcipher = Join-Path $nativeWork 'sources/sqlcipher-sqlcipher-355d4db'
$sqliteLibrary = Join-Path $sqlcipher 'libsqlite3.lib'
$crypto = Join-Path $nativeWork 'openssl-install/lib/libcrypto.lib'
Hash $sqliteLibrary | Out-Null
Hash $crypto | Out-Null
Invoke-Checked npm.cmd @('ci') $oldRoot
Invoke-Checked node.exe @('apps/client/windows/scripts/install-electron.mjs') $oldRoot
Invoke-Checked npm.cmd @('run', 'native:build') $oldRoot
$oldAddon = Join-Path $oldRoot 'apps/client/windows/native/dm-storage'
# The archived 2026 binding.gyp sets /std:c11. Current Electron node-gyp also
# supplies /std:c++20 to MSVC, and cl rejects the conflicting options before
# compiling the byte-exact old C source. Remove only that obsolete build flag
# in this disposable QA copy; keep the C source and all linked libraries pinned.
$oldBindingFile = Join-Path $oldAddon 'binding.gyp'
$oldBinding = Get-Content -LiteralPath $oldBindingFile -Raw
$obsoleteFlag = '"msvs_settings"\s*:\s*\{\s*"VCCLCompilerTool"\s*:\s*\{\s*"AdditionalOptions"\s*:\s*\[\s*"/std:c11"\s*\]\s*\}\s*\}\s*,'
if ([regex]::Matches($oldBinding, $obsoleteFlag).Count -ne 1) {
  throw 'Archived legacy storage build rule differs from the reviewed /std:c11 conflict'
}
[IO.File]::WriteAllText($oldBindingFile, [regex]::Replace($oldBinding, $obsoleteFlag, '', 1))
Invoke-Checked node.exe @('node_modules/node-gyp/bin/node-gyp.js', 'rebuild',
  "--directory=$oldAddon", "--target=$oldElectronVersion", '--arch=x64',
  '--dist-url=https://electronjs.org/headers', "--sqlcipher_include_dir=$sqlcipher",
  "--sqlcipher_library=$sqliteLibrary", "--sqlcipher_crypto_library=$crypto") $oldRoot
$oldAddonFile = Join-Path $oldAddon 'build/Release/pawtalk_dm_storage.node'
Hash $oldAddonFile | Out-Null
$dependencies = & dumpbin.exe /dependents $oldAddonFile
if ($LASTEXITCODE -ne 0 -or ($dependencies -join "`n") -match '(?im)^\s*(?:sqlite3|libcrypto(?:-3-x64)?|libssl(?:-3-x64)?)\.dll\s*$') {
  throw 'Legacy storage addon has an unqualified dynamic crypto dependency'
}

$oldConfig = Join-Path $oldRoot 'apps/client/windows/electron-builder.ear14-legacy-qa.cjs'
@'
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
    process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    process.env.PAWTALK_EAR14_INSTALLED_QA !== '1') {
  throw new Error('Legacy EAR-14 fixture requires the hosted manual job');
}
const base = require('./electron-builder.cjs');
module.exports = {
  ...base,
  directories: { ...base.directories, output: 'release/ear14-legacy-qa' },
  // The archived source has no .git metadata. Keep update-info generation
  // deterministic without inferring a live publisher from the runner token.
  publish: { provider: 'generic', url: 'https://example.invalid/pawtalk-ear14-qa/' },
  extraMetadata: { ...base.extraMetadata, pawtalkEar14Fixture: 'legacy-safe-storage' },
  extraResources: [...base.extraResources,
    { from: 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
      to: 'pawtalk_dm_storage.node' }],
};
'@ | Set-Content -LiteralPath $oldConfig -Encoding utf8

Invoke-Checked npm.cmd @('run', 'server:prepare') $oldRoot
Invoke-Checked npm.cmd @('run', 'build') $oldRoot
Invoke-Checked node.exe @('node_modules/electron-builder/cli.js', '--config',
  'apps/client/windows/electron-builder.ear14-legacy-qa.cjs', '--win', 'nsis', '--x64', '--publish', 'never') $oldRoot
Invoke-Checked npm.cmd @('run', 'server:prepare') $root
Invoke-Checked npm.cmd @('run', 'build') $root
Invoke-Checked node.exe @('node_modules/electron-builder/cli.js', '--config',
  'apps/client/windows/electron-builder.ear14-qa.cjs', '--win', 'nsis', '--x64', '--publish', 'never') $root

$oldManifest = Join-Path $work 'old-fixture.json'
$newManifest = Join-Path $work 'new-fixture.json'
$oldHash = Write-Fixture $oldSource $oldRoot (Join-Path $oldRoot 'release/ear14-legacy-qa') $false $oldManifest
$newHash = Write-Fixture $currentSource $root (Join-Path $root 'release/ear14-direct-qa') $true $newManifest
Invoke-Checked node.exe @('apps/client/windows/scripts/qualify-friends-installed-upgrade-downgrade.mjs',
  $oldManifest, $oldHash, $newManifest, $newHash) $root

"EAR-14 installed QA: old source $oldSource, new source $currentSource, old installer $((Get-Content $oldManifest -Raw | ConvertFrom-Json).installerSha256), new installer $((Get-Content $newManifest -Raw | ConvertFrom-Json).installerSha256). Both are unpublished QA fixtures; old is not a historical shipped production installer." |
  Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY

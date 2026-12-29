param([Parameter(Mandatory = $true)][string]$EvidenceDir)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Hosted Client QA only, including an exact-main Preflight candidate. The
# ordinary installer is built before this script temporarily replaces the npm
# prebuild on the same runner. The caller must be a workflow_dispatch run.
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:CI -ne 'true' -or
    $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
    $env:PAWTALK_SIGNAL_SOURCE_INSTALLED_QA -ne '1' -or
    -not $env:GITHUB_RUN_ID -or -not $env:GITHUB_RUN_ATTEMPT -or
    -not [IO.Path]::IsPathFullyQualified($EvidenceDir)) {
  throw 'Signal source-installed QA requires a hosted Client workflow_dispatch job'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../../../../..')).Path
$evidence = [IO.Path]::GetFullPath($EvidenceDir)
$resultFile = Join-Path $evidence 'result.json'
$sourceResult = Get-Content -LiteralPath $resultFile -Raw | ConvertFrom-Json
$buildRoot = "C:\psl-$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT"
$binary = Join-Path $buildRoot 'target/x86_64-pc-windows-msvc/release/signal_node.dll'
$maps = @(Get-ChildItem -LiteralPath (Join-Path $buildRoot 'target') -Recurse -Filter '*signal_node*.map' -File)
$published = Join-Path $root 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node'
$backup = Join-Path $buildRoot 'published-signal-backup.node'
$capture = Join-Path $root 'apps/client/windows/scripts/capture-friends-signal-link-output.mjs'
$qaOutput = Join-Path $root 'release/friends-stock-qa'
$pinnedPublished = '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3'

function Assert-Digest([string]$File, [string]$Expected, [string]$Label) {
  if ($Expected -cnotmatch '^[a-f0-9]{64}$' -or -not (Test-Path -LiteralPath $File -PathType Leaf) -or
      (([IO.File]::GetAttributes($File) -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
    throw "$Label is unavailable or unqualified"
  }
  $actual = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -cne $Expected) { throw "$Label differs from the recorded SHA-256" }
}
function Invoke-Captured([string]$Output, [int]$MaxMiB, [string[]]$Arguments) {
  & node.exe $capture ($MaxMiB * 1024 * 1024) $Output node.exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Bounded QA command failed; see $Output" }
}

if ($sourceResult.scope -cne 'independent Windows libsignal-node source/link experiment' -or
    $sourceResult.sourceCommit -cne '68ba4f58a6c41553ac31c955d34d961b181e062b' -or
    $sourceResult.publishedNpmNodeSha256 -cne $pinnedPublished -or
    $sourceResult.conclusion -cne 'INDEPENDENT_REBUILD_ONLY_NOT_PUBLISHED_LINK_PROOF' -or
    $sourceResult.exactByteMatch -ne $false -or
    $maps.Count -ne 1 -or $maps[0].Length -ne $sourceResult.rebuiltLinkerMapBytes -or
    (Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $qaOutput)) {
  throw 'Signal source/link evidence or fresh QA output is unavailable'
}
Assert-Digest $binary $sourceResult.rebuiltDllSha256 'Rebuilt Signal DLL'
Assert-Digest $maps[0].FullName $sourceResult.rebuiltLinkerMapSha256 'Rebuilt Signal linker map'
Assert-Digest $published $pinnedPublished 'Published npm Signal prebuild'
$version = (Get-Content -LiteralPath (Join-Path $root 'apps/client/windows/package.json') -Raw | ConvertFrom-Json).version
$ordinaryInstaller = Join-Path $root "release/PawTalk Setup $version.exe"
$ordinaryHash = (Get-FileHash -LiteralPath $ordinaryInstaller -Algorithm SHA256).Hash.ToLowerInvariant()
Copy-Item -LiteralPath $published -Destination $backup
Assert-Digest $backup $pinnedPublished 'Saved published Signal prebuild'

$qaReport = $null
$nativeSelectors = @('@SIGNALAPP/LIBSIGNAL_CLIENT_WIN32_PREBUILD',
  '@SIGNALAPP/LIBSIGNAL_CLIENT_PREBUILD', 'PREBUILDS_ONLY', 'NPM_CONFIG_ARCH',
  'NPM_CONFIG_PLATFORM', 'LIBC', 'ARM_VERSION', 'NODE_PATH', 'NODE_OPTIONS')
$previousSelectors = @{}
try {
  foreach ($name in $nativeSelectors) {
    $previousSelectors[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
  }
  Copy-Item -LiteralPath $binary -Destination $published -Force
  Assert-Digest $published $sourceResult.rebuiltDllSha256 'Selected source-built Signal addon'
  $loaderFile = Join-Path $root 'node_modules/node-gyp-build/index.js'
  $platformPackage = Join-Path $root 'node_modules/@signalapp/libsignal-client-win32'
  $selectionScript = 'const loader=require(process.argv[1]); process.stdout.write(loader.resolve(process.argv[2]));'
  $selectionLog = Join-Path $evidence 'source-native-selection.txt'
  Invoke-Captured $selectionLog 1 @('-e', $selectionScript, $loaderFile, $platformPackage)
  if ([IO.Path]::GetFullPath((Get-Content -LiteralPath $selectionLog -Raw)) -ne
      [IO.Path]::GetFullPath($published)) {
    throw 'Signal native loader did not select the source-built addon'
  }
  $env:PAWTALK_TEST_LIBSIGNAL_PACKAGE = Join-Path $root 'node_modules/@signalapp/libsignal-client'
  $env:PAWTALK_TEST_DM_STORAGE_NATIVE = Join-Path $root 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node'
  $nativeSessionLog = Join-Path $evidence 'source-native-sessions.txt'
  Invoke-Captured $nativeSessionLog 8 @('--test', '--test-reporter=tap',
    'apps/client/windows/tests/friends-ear18-signal-order-qualification.test.mjs',
    'apps/client/windows/tests/friends-ear19-isolated-signal-qualification.test.mjs')
  $nativeSummary = Get-Content -LiteralPath $nativeSessionLog -Raw
  if ($nativeSummary -notmatch '(?m)^# tests 3\s*$' -or
      $nativeSummary -notmatch '(?m)^# pass 3\s*$' -or
      $nativeSummary -notmatch '(?m)^# fail 0\s*$' -or
      $nativeSummary -notmatch '(?m)^# skipped 0\s*$') {
    throw 'Source-built Signal native sessions did not execute all three tests'
  }
  $env:PAWTALK_FRIENDS_STOCK_QA = 'qualified-native-candidate'
  Invoke-Captured (Join-Path $evidence 'source-installed-build.txt') 16 @(
    'node_modules/electron-builder/cli.js', '--config',
    'apps/client/windows/electron-builder.friends-qa.cjs', '--win', 'nsis', '--x64', '--publish', 'never')
  Invoke-Captured (Join-Path $evidence 'source-installed-verify.txt') 4 @(
    'apps/client/windows/scripts/qualify-friends-stock-installer.mjs')
  $installedResult = Get-Content -LiteralPath (Join-Path $evidence 'source-installed-verify.txt') -Raw | ConvertFrom-Json
  if ($installedResult.result -cne 'FRIENDS_STOCK_INSTALLED_NATIVE_PASS' -or
      $installedResult.stockFriendsMainQualified -ne $true -or
      $installedResult.stockFriendsUIQualified -ne $false -or
      $installedResult.updateDowngradeQualified -ne $false) {
    throw 'Installed source-built Signal QA result is incomplete'
  }
  $installedNode = Join-Path $installedResult.installed 'resources/friends-signal/node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node'
  Assert-Digest $installedNode $sourceResult.rebuiltDllSha256 'Installed source-built Signal addon'
  Assert-Digest $ordinaryInstaller $ordinaryHash 'Previously built ordinary installer'
  $qaReport = [ordered]@{
    scope = 'unpublished source-built Signal installed QA candidate'
    githubRunId = $env:GITHUB_RUN_ID
    githubRunAttempt = $env:GITHUB_RUN_ATTEMPT
    sourceCommit = $sourceResult.sourceCommit
    sourceArchiveSha256 = $sourceResult.sourceArchiveSha256
    cargoLockSha256 = $sourceResult.cargoLockSha256
    rebuiltDllSha256 = $sourceResult.rebuiltDllSha256
    rebuiltLinkerMapBytes = $sourceResult.rebuiltLinkerMapBytes
    rebuiltLinkerMapSha256 = $sourceResult.rebuiltLinkerMapSha256
    installedNodeSha256 = (Get-FileHash -LiteralPath $installedNode -Algorithm SHA256).Hash.ToLowerInvariant()
    qaInstallerSha256 = $installedResult.installerSha256
    ordinaryInstallerSha256 = $ordinaryHash
    nativeSessionTestsPass = 3
    publishedNpmNodeSha256 = $pinnedPublished
    publishedNpmInventoryQualified = $false
    productionActivation = $false
    result = 'SOURCE_BUILT_SIGNAL_INSTALLED_QA_PASS'
  }
} finally {
  try {
    Copy-Item -LiteralPath $backup -Destination $published -Force
    Assert-Digest $published $pinnedPublished 'Restored published npm Signal prebuild'
    Remove-Item -LiteralPath $backup
  } finally {
    foreach ($name in $nativeSelectors) {
      [Environment]::SetEnvironmentVariable($name, $previousSelectors[$name], 'Process')
    }
    Remove-Item Env:PAWTALK_TEST_LIBSIGNAL_PACKAGE,Env:PAWTALK_TEST_DM_STORAGE_NATIVE,Env:PAWTALK_FRIENDS_STOCK_QA -ErrorAction SilentlyContinue
  }
}
$qaReport | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $evidence 'source-installed-result.json') -Encoding utf8
Write-Output $qaReport.result

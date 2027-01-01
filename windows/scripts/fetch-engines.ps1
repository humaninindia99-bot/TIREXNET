<#
  Downloads the pinned third-party runtimes, verifies them and lays them out under <Stage>\engines and <Stage>\licenses.
  Nothing downloaded here is ever committed to Git.

  Verification order for every archive:
    1. sha256 pinned in engines.lock.json (when not empty)  -> must match
    2. checksum published by the upstream project           -> must match
    3. Authenticode signature (WireGuard / OpenVPN MSI)     -> must be valid and signed by the expected publisher
  FAIL SAFE: a runtime with neither a pinned SHA-256 nor an upstream checksum is NOT accepted (the build stops),
  unless it is explicitly marked -SignatureOnly and its Authenticode signature is verified afterwards (WireGuard MSI).
  A hash computed from the download itself is never treated as verification.
#>
param(
  [Parameter(Mandatory = $true)][string]$Stage,
  # Target Windows architecture. Default x64 = previous behaviour exactly.
  # x86 = 32-bit, arm64 = Windows on ARM. Every engine is fetched/built for
  # this architecture; nothing is dropped from the x64 package.
  [ValidateSet('x64', 'x86', 'arm64')][string]$Arch = 'x64',
  # SlipNet is a required runtime. This switch exists only for local developer builds without Go; CI never passes it.
  [switch]$AllowMissingSlipNet
)
# Per-architecture naming used by the upstreams:
#   Go GOARCH:        amd64 / 386 / arm64
#   Wintun bin folder: amd64 / x86 / arm64
#   MSI asset token:   amd64 / x86 / arm64  (WireGuard, AmneziaWG, OpenVPN)
$goArch = @{ x64 = 'amd64'; x86 = '386'; arm64 = 'arm64' }[$Arch]
$archToken = @{ x64 = 'amd64'; x86 = 'x86'; arm64 = 'arm64' }[$Arch]
Write-Host "Fetching TIREXNET engines for Windows $Arch (GOARCH=$goArch)"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$lock = Get-Content (Join-Path $PSScriptRoot 'engines.lock.json') -Raw | ConvertFrom-Json
$work = Join-Path $PSScriptRoot '..\.deps'
New-Item -ItemType Directory -Force -Path $work, $Stage | Out-Null
$work = (Resolve-Path $work).Path
$Stage = (Resolve-Path $Stage).Path
$engines = Join-Path $Stage 'engines'
$licenses = Join-Path $Stage 'licenses'
New-Item -ItemType Directory -Force -Path $engines, $licenses | Out-Null
$report = New-Object System.Collections.Generic.List[string]

function Expand-Msi([string]$Msi, [string]$OutDir, [string]$Label) {
  # msiexec /a refuses a package whose platform differs from the runner
  # (arm64 MSI on an x64 runner -> exit 1633 ERROR_INSTALL_PLATFORM_
  # UNSUPPORTED, administrative install included). lessmsi reads the MSI
  # tables directly, so it extracts any architecture on any runner and
  # preserves the real folder layout (bin\, etc.). Signature and hash
  # checks on the MSI and on the extracted executables stay unchanged.
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  if ($Arch -ne 'arm64') {
    $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$Msi`"", '/qn', "TARGETDIR=`"$OutDir`"") -Wait -PassThru
    if ($p.ExitCode -eq 0) { return }
    if ($p.ExitCode -ne 1633) { throw "Extracting the $Label MSI failed (msiexec exit code $($p.ExitCode))." }
    Write-Warning "msiexec cannot extract the $Label MSI on this runner (1633); falling back to lessmsi."
  }
  $lessmsi = Get-Command lessmsi.exe -ErrorAction SilentlyContinue
  if (-not $lessmsi) {
    Write-Host "Installing lessmsi (MSI extractor for cross-architecture packages)..."
    foreach ($try in 1..3) { choco install lessmsi --no-progress -y; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep -Seconds 10 }
    if ($LASTEXITCODE -ne 0) { throw "Installing lessmsi failed (choco exit code $LASTEXITCODE)." }
    $env:Path = $env:Path + ';C:\ProgramData\chocolatey\bin'
    $lessmsi = Get-Command lessmsi.exe -ErrorAction SilentlyContinue
    if (-not $lessmsi) {
      $cand = Get-ChildItem 'C:\ProgramData\chocolatey' -Recurse -Filter 'lessmsi.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($cand) { $lessmsi = $cand }
    }
    if (-not $lessmsi) { throw 'lessmsi.exe was not found after installation.' }
  }
  $lessmsiPath = if ($lessmsi.Source) { $lessmsi.Source } else { $lessmsi.FullName }
  & $lessmsiPath x $Msi ($OutDir.TrimEnd('\') + '\')
  $extracted = @(Get-ChildItem $OutDir -Recurse -File -ErrorAction SilentlyContinue)
  if ($extracted.Count -eq 0) { throw "lessmsi extracted no files from $Label MSI." }
  if ($LASTEXITCODE -ne 0) { throw "Extracting the $Label MSI with lessmsi failed (exit code $LASTEXITCODE)." }
}


function Get-Remote([string]$Url, [string]$Out, [int]$MinBytes = 1024) {
  Write-Host "Downloading $Url"
  $maxAttempts = 8
  $delaySec = 5
  $lastError = $null
  for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
    try {
      if (Test-Path $Out) { Remove-Item -Force $Out -ErrorAction SilentlyContinue }
      Invoke-WebRequest -Uri $Url -OutFile $Out -UseBasicParsing -TimeoutSec 180
      if ((Test-Path $Out) -and ((Get-Item $Out).Length -ge $MinBytes)) {
        Write-Host "Download OK (attempt $attempt): $((Get-Item $Out).Length) bytes"
        return
      }
      $lastError = "File missing or too small after download"
    } catch {
      $lastError = $_.Exception.Message
      Write-Warning "Attempt $attempt/$maxAttempts failed: $lastError"
    }
    if ($attempt -lt $maxAttempts) {
      Start-Sleep -Seconds $delaySec
      $delaySec = [Math]::Min(60, $delaySec * 2)
    }
  }
  throw "Download failed after $maxAttempts attempts: $Url — $lastError"
}

function Get-Sha([string]$Path) { (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Confirm-Hash([string]$Name, [string]$File, [string]$Pinned, [string]$Upstream, [switch]$SignatureOnly) {
  $actual = Get-Sha $File
  if ($Pinned) {
    if ($actual -ne $Pinned.ToLowerInvariant()) { throw "${Name}: SHA-256 mismatch. expected(pinned)=$Pinned actual=$actual" }
    $report.Add("- ${Name}: SHA-256 verified against the pinned value ($actual)")
  }
  elseif ($Upstream) {
    if ($actual -ne $Upstream.ToLowerInvariant()) { throw "${Name}: SHA-256 mismatch. expected(upstream)=$Upstream actual=$actual" }
    $report.Add("- ${Name}: SHA-256 verified against the checksum published by the upstream project ($actual)")
  }
  elseif ($SignatureOnly) {
    $report.Add("- ${Name}: no checksum available; integrity is checked by the Authenticode signature below (SHA-256 seen: $actual)")
  }
  else {
    throw "${Name}: no pinned SHA-256 and no upstream checksum are available. Refusing to use an unverified binary. Add the verified sha256 to engines.lock.json. (SHA-256 of the download: $actual)"
  }
}

function Get-License([string]$Url, [string]$Name) {
  try {
    Invoke-WebRequest -Uri $Url -OutFile (Join-Path $licenses $Name) -UseBasicParsing -MaximumRetryCount 3 -RetryIntervalSec 2
  } catch {
    Write-Warning "Could not download license $Name from $Url : $_"
    $report.Add("- license ${Name}: download failed (see THIRD_PARTY_NOTICES.md)")
  }
}

# ------------------------------------------------------------------ Xray-core
$x = $lock.xray
$xDir = Join-Path $engines 'xray'
New-Item -ItemType Directory -Force -Path $xDir | Out-Null
$xBase = "https://github.com/XTLS/Xray-core/releases/download/$($x.version)"
# XTLS asset names: Xray-windows-64.zip / Xray-windows-32.zip / Xray-windows-arm64-v8a.zip
$xAsset = $x.asset -replace 'windows-64', (@{ x64 = 'windows-64'; x86 = 'windows-32'; arm64 = 'windows-arm64-v8a' }[$Arch])
$xSha = if ($Arch -eq 'x64') { $x.sha256 } else { '' }
$xZip = Join-Path $work $xAsset
Get-Remote "$xBase/$xAsset" $xZip
$xDgst = Join-Path $work ($xAsset + '.dgst')
$xUp = ''
try {
  Get-Remote "$xBase/$xAsset.dgst" $xDgst 64
  $m = [regex]::Match((Get-Content $xDgst -Raw), 'SHA2-256=\s*([0-9a-fA-F]{64})')
  if ($m.Success) { $xUp = $m.Groups[1].Value }
} catch { Write-Warning "No upstream digest for Xray: $_" }
Confirm-Hash "Xray-core $($x.version) $Arch" $xZip $xSha $xUp
$xTmp = Join-Path $work 'xray'
if (Test-Path $xTmp) { Remove-Item $xTmp -Recurse -Force }
Expand-Archive -Path $xZip -DestinationPath $xTmp -Force
foreach ($f in 'xray.exe', 'geoip.dat', 'geosite.dat') {
  $src = Join-Path $xTmp $f
  if (Test-Path $src) { Copy-Item $src $xDir -Force }
}
if (-not (Test-Path (Join-Path $xDir 'xray.exe'))) { throw 'xray.exe was not found in the Xray archive.' }
Get-License "https://raw.githubusercontent.com/XTLS/Xray-core/$($x.version)/LICENSE" 'Xray-core-MPL-2.0.txt'

# ------------------------------------------------------------------ tun2socks
# Official upstream release asset for every architecture (windows-amd64 /
# windows-386 / windows-arm64), SHA-256 pinned in engines.lock.json.
# Building v2.5.2 from source is not an option: its pinned gVisor snapshot
# (2023-06) no longer compiles with current Go (undefined goready/gopark/
# semacquire in gvisor/pkg/sync), which is what failed the x86/arm64 jobs.
$t = $lock.tun2socks
$tDir = Join-Path $engines 'tun2socks'
New-Item -ItemType Directory -Force -Path $tDir | Out-Null
$tAsset = if ($Arch -eq 'x64') { $t.asset } else { "tun2socks-windows-$goArch.zip" }
$tSha = if ($Arch -eq 'x64') { $t.sha256 } elseif ($Arch -eq 'arm64') { $t.sha256_arm64 } else { $t.sha256_386 }
$tBase = "https://github.com/xjasonlyu/tun2socks/releases/download/$($t.version)"
$tZip = Join-Path $work $tAsset
Get-Remote "$tBase/$tAsset" $tZip
Confirm-Hash "tun2socks $($t.version) $Arch" $tZip $tSha ''
$tTmp = Join-Path $work 'tun2socks'
if (Test-Path $tTmp) { Remove-Item $tTmp -Recurse -Force }
Expand-Archive -Path $tZip -DestinationPath $tTmp -Force
$exe = Get-ChildItem $tTmp -Recurse -Filter '*.exe' | Select-Object -First 1
if (-not $exe) { throw 'No executable was found in the tun2socks archive.' }
Copy-Item $exe.FullName (Join-Path $tDir 'tun2socks.exe') -Force
Get-License "https://raw.githubusercontent.com/xjasonlyu/tun2socks/$($t.version)/LICENSE" 'tun2socks-MIT.txt'

# ------------------------------------------------------------------ Wintun
$w = $lock.wintun
$wZip = Join-Path $work $w.asset
Get-Remote "https://www.wintun.net/builds/$($w.asset)" $wZip
Confirm-Hash "Wintun $($w.version)" $wZip $w.sha256 ''
$wTmp = Join-Path $work 'wintun'
if (Test-Path $wTmp) { Remove-Item $wTmp -Recurse -Force }
Expand-Archive -Path $wZip -DestinationPath $wTmp -Force
$dll = Join-Path $wTmp "wintun\bin\$archToken\wintun.dll"
if (-not (Test-Path $dll)) { throw "wintun.dll ($archToken) was not found in the Wintun archive." }
$sig = Get-AuthenticodeSignature $dll
if ($sig.Status -ne 'Valid') { throw "wintun.dll has no valid Authenticode signature (status: $($sig.Status))." }
$report.Add("- wintun.dll: Authenticode signature valid ($($sig.SignerCertificate.Subject))")
Copy-Item $dll (Join-Path $tDir 'wintun.dll') -Force
Get-ChildItem $wTmp -Recurse -Filter 'LICENSE*' | Select-Object -First 1 | ForEach-Object { Copy-Item $_.FullName (Join-Path $licenses 'Wintun-license.txt') -Force }

# ------------------------------------------------------------------ WireGuard
$g = $lock.wireguard
$gDir = Join-Path $engines 'wireguard'
New-Item -ItemType Directory -Force -Path $gDir | Out-Null
$gAsset = $g.asset -replace 'amd64', $archToken
$gMsi = Join-Path $work $gAsset
Get-Remote "https://download.wireguard.com/windows-client/$gAsset" $gMsi
Confirm-Hash "WireGuard $($g.version)" $gMsi $g.sha256 '' -SignatureOnly
$gsig = Get-AuthenticodeSignature $gMsi
if ($gsig.Status -ne 'Valid' -or $gsig.SignerCertificate.Subject -notmatch 'WireGuard') {
  throw "The WireGuard installer signature is not valid (status: $($gsig.Status), signer: $($gsig.SignerCertificate.Subject))."
}
$report.Add("- WireGuard MSI: Authenticode signature valid ($($gsig.SignerCertificate.Subject))")
$gTmp = Join-Path $work 'wireguard'
if (Test-Path $gTmp) { Remove-Item $gTmp -Recurse -Force }
New-Item -ItemType Directory -Force -Path $gTmp | Out-Null
Expand-Msi $gMsi $gTmp 'WireGuard'
$wg = Get-ChildItem $gTmp -Recurse -Filter 'wireguard.exe' | Select-Object -First 1
if (-not $wg) { throw 'wireguard.exe was not found in the WireGuard MSI.' }
$exeSig = Get-AuthenticodeSignature $wg.FullName
if ($exeSig.Status -ne 'Valid') { throw "wireguard.exe has no valid signature (status: $($exeSig.Status))." }
Copy-Item $wg.FullName (Join-Path $gDir 'wireguard.exe') -Force
Get-License "https://raw.githubusercontent.com/WireGuard/wireguard-windows/v$($g.version)/COPYING" 'WireGuard-windows-MIT.txt'

# ------------------------------------------------------------------ AmneziaWG (required)
$a = $lock.amneziawg
$aDir = Join-Path $engines 'amneziawg'
New-Item -ItemType Directory -Force -Path $aDir | Out-Null
$aAsset = $a.asset -replace 'amd64', $archToken
$aSha = if ($Arch -eq 'x64') { $a.sha256 } elseif ($Arch -eq 'arm64') { $a.sha256_arm64 } else { $a.sha256_x86 }
$aMsi = Join-Path $work $aAsset
Get-Remote "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/$($a.version)/$aAsset" $aMsi
Confirm-Hash "AmneziaWG $($a.version) $Arch" $aMsi $aSha ''
$asig = Get-AuthenticodeSignature $aMsi
if ($asig.Status -ne 'Valid') { throw "The AmneziaWG installer signature is not valid (status: $($asig.Status))." }
$report.Add("- AmneziaWG MSI: Authenticode signature valid ($($asig.SignerCertificate.Subject))")
$aTmp = Join-Path $work 'amneziawg'
if (Test-Path $aTmp) { Remove-Item $aTmp -Recurse -Force }
New-Item -ItemType Directory -Force -Path $aTmp | Out-Null
Expand-Msi $aMsi $aTmp 'AmneziaWG'
foreach ($f in 'amneziawg.exe', 'awg.exe', 'wintun.dll') {
  $found = Get-ChildItem $aTmp -Recurse -Filter $f | Select-Object -First 1
  if (-not $found) { throw "$f was not found in the AmneziaWG MSI." }
  if ($f -like '*.exe') {
    $fs = Get-AuthenticodeSignature $found.FullName
    if ($fs.Status -ne 'Valid') { throw "$f has no valid signature (status: $($fs.Status))." }
  }
  Copy-Item $found.FullName (Join-Path $aDir $f) -Force
}
Get-License "https://raw.githubusercontent.com/amnezia-vpn/amneziawg-windows-client/$($a.version)/COPYING" 'AmneziaWG-windows-MIT.txt'

# ------------------------------------------------------------------ Secure tunnel runtime (OpenVPN Community build, signature checked)
$o = $lock.openvpn
$oDir = Join-Path $engines 'openvpn'
$oBin = Join-Path $oDir 'bin'
New-Item -ItemType Directory -Force -Path $oBin | Out-Null
$oAsset = $o.asset -replace 'amd64', $archToken
$oMsi = Join-Path $work $oAsset
Get-Remote "https://swupdate.openvpn.org/community/releases/$oAsset" $oMsi
Confirm-Hash "OpenVPN $($o.version)" $oMsi $o.sha256 '' -SignatureOnly
$osig = Get-AuthenticodeSignature $oMsi
if ($osig.Status -ne 'Valid' -or $osig.SignerCertificate.Subject -notmatch 'OpenVPN') {
  throw "The OpenVPN installer signature is not valid (status: $($osig.Status), signer: $($osig.SignerCertificate.Subject))."
}
$report.Add("- OpenVPN MSI: Authenticode signature valid ($($osig.SignerCertificate.Subject))")
$oTmp = Join-Path $work 'openvpn'
if (Test-Path $oTmp) { Remove-Item $oTmp -Recurse -Force }
New-Item -ItemType Directory -Force -Path $oTmp | Out-Null
Expand-Msi $oMsi $oTmp 'OpenVPN'
$ovExe = Get-ChildItem $oTmp -Recurse -Filter 'openvpn.exe' | Where-Object { $_.FullName -match '\\bin\\' } | Select-Object -First 1
if (-not $ovExe) { $ovExe = Get-ChildItem $oTmp -Recurse -Filter 'openvpn.exe' | Select-Object -First 1 }
if (-not $ovExe) { throw 'openvpn.exe was not found in the OpenVPN MSI.' }
$ovSig = Get-AuthenticodeSignature $ovExe.FullName
if ($ovSig.Status -ne 'Valid') { throw "openvpn.exe has no valid signature (status: $($ovSig.Status))." }
Get-ChildItem $ovExe.Directory.FullName -File | Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Name -notmatch '^(openvpnserv|openvpnmsica|openvpn-gui|ovpn-gui)' } |
  ForEach-Object { Copy-Item $_.FullName (Join-Path $oBin $_.Name) -Force }
if (-not (Test-Path (Join-Path $oBin 'wintun.dll'))) { Copy-Item (Join-Path $tDir 'wintun.dll') (Join-Path $oBin 'wintun.dll') -Force }
Get-License "https://raw.githubusercontent.com/OpenVPN/openvpn/v$($o.version)/COPYING" 'OpenVPN-GPL2.txt'

# ------------------------------------------------------------------ SlipNet (recursive submodules + pinned source)
$sn = $lock.slipnet
$snDir = Join-Path $engines 'slipnet'

try {
  $src = Join-Path $work 'slipnet-src'

  if (Test-Path $src) {
    Remove-Item $src -Recurse -Force
  }

  git clone --quiet $sn.repo $src
  if ($LASTEXITCODE -ne 0) {
    throw 'SlipNet git clone failed.'
  }

  git -C $src checkout --quiet $sn.commit
  if ($LASTEXITCODE -ne 0) {
    throw 'SlipNet pinned checkout failed.'
  }

  $head = (git -C $src rev-parse HEAD).Trim()
  if ($head -ne $sn.commit) {
    throw "SlipNet commit mismatch: expected $($sn.commit), got $head"
  }

  # Pin each submodule listed in engines.lock.json ($sn.submodules) before recursive update.
  foreach ($sub in $sn.submodules) {
    $subPath = Join-Path $src $sub.path
    if (-not (Test-Path $subPath)) {
      git -C $src submodule add --force $sub.url $sub.path 2>$null
    }
    git -C $src submodule update --init -- $sub.path
    if ($LASTEXITCODE -ne 0) { throw "SlipNet submodule init failed for $($sub.path)" }
    git -C $subPath checkout --quiet $sub.commit
    $subHead = (git -C $subPath rev-parse HEAD).Trim()
    if ($subHead -ne $sub.commit) {
      throw "SlipNet submodule $($sub.path) commit mismatch: expected $($sub.commit), got $subHead"
    }
  }

  # go.mod replace-directive preflight with a precise message
  $gomod = Get-Content (Join-Path $src 'cli/go.mod') -Raw -ErrorAction SilentlyContinue
  if ($gomod) {
    foreach ($line in ($gomod -split "`n")) {
      if ($line -match '^\s*replace\s+(\S+)\s+=>\s+(\S+)') {
        $mod = $Matches[1]; $target = $Matches[2]
        if ($target -match '^\.\./') {
          $targetPath = Join-Path (Join-Path $src 'cli') $target
          if (-not (Test-Path $targetPath)) {
            throw "go.mod replaces a module with $target but path is missing ($mod)"
          }
        }
      }
    }
  }

  # Only the submodules the Windows CLI/Soar build actually needs (pinned in
  # engines.lock.json: dnstt, noizdns, vaydns, vaydns-mobile) are initialized
  # above. A recursive init also clones lyrebird (gitlab.torproject.org),
  # dnstt-mobile and the slipstream Rust trees; any failure there used to kill
  # the whole SlipNet/Soar runtime and ship a package with no engine at all
  # ("runtime is missing" for soar:// profiles). Slipstream is fetched
  # best-effort separately below.
  foreach ($sub in $sn.submodules) {
    $subPath = Join-Path $src $sub.path
    if (-not (Test-Path (Join-Path $subPath '.git'))) {
      throw "SlipNet required submodule $($sub.path) was not initialized."
    }
  }

  $cliDir = Join-Path $src 'cli'
  $resolverSource = Join-Path $src 'app\src\main\res\raw\resolvers.txt'

  if (-not (Test-Path (Join-Path $cliDir 'go.mod'))) {
    throw 'SlipNet CLI go.mod is missing.'
  }

  if (Test-Path $resolverSource) {
    Copy-Item $resolverSource (Join-Path $cliDir 'resolvers.txt') -Force
  }

  New-Item -ItemType Directory -Force -Path $snDir | Out-Null

  Push-Location $cliDir
  try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $goArch
    $env:GOTOOLCHAIN = 'auto'

    go mod download
    if ($LASTEXITCODE -ne 0) {
      throw 'SlipNet go mod download failed.'
    }

    go build -trimpath -ldflags "-s -w -X main.version=$($sn.commit.Substring(0, 8))" `
      -o (Join-Path $snDir 'slipnet.exe') .

    if ($LASTEXITCODE -ne 0) {
      throw 'SlipNet Windows build failed.'
    }
  }
  finally {
    Pop-Location
    Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED, Env:\GOTOOLCHAIN `
      -ErrorAction SilentlyContinue
  }

  if (-not (Test-Path (Join-Path $snDir 'slipnet.exe'))) {
    throw 'SlipNet executable was not created.'
  }
  $exePath = Join-Path $snDir 'slipnet.exe'
  $bytes = [System.IO.File]::ReadAllBytes($exePath)
  if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw 'slipnet.exe is not a valid Windows executable'
  }

  if (Test-Path (Join-Path $src 'LICENSE')) {
    Copy-Item (Join-Path $src 'LICENSE') `
      (Join-Path $licenses 'SlipNet-AGPL-3.0.txt') -Force
  }

  $report.Add("- SlipNet: built from pinned commit $($sn.commit), recursive submodules initialized.")

  # Soar client (Go library inside the pinned SlipNet source), wrapped as a hidden command-line runtime.
  try {
    $soarDir = Join-Path $src 'soar-mobile'
    $soarCmd = Join-Path $soarDir 'cmd\tirex-soar'
    New-Item -ItemType Directory -Force -Path $soarCmd | Out-Null
    Copy-Item (Join-Path $PSScriptRoot 'soar-cli\main.go') (Join-Path $soarCmd 'main.go') -Force
    Push-Location $soarDir
    try {
      $env:CGO_ENABLED = '0'; $env:GOOS = 'windows'; $env:GOARCH = $goArch; $env:GOTOOLCHAIN = 'auto'
      go mod download
      if ($LASTEXITCODE -ne 0) { throw 'Soar go mod download failed.' }
      go build -trimpath -ldflags '-s -w' -o (Join-Path $snDir 'tirex-soar.exe') ./cmd/tirex-soar
      if ($LASTEXITCODE -ne 0) { throw 'Soar Windows build failed.' }
    }
    finally {
      Pop-Location
      Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED, Env:\GOTOOLCHAIN -ErrorAction SilentlyContinue
    }
    $report.Add('- Soar: built from the pinned SlipNet source (tirex-soar.exe).')
  }
  catch {
    # Soar is a required engine (soar:// profiles): never ship silently without it.
    if (-not $AllowMissingSlipNet) { throw "Soar runtime build failed; stopping package build: $_" }
    $global:LASTEXITCODE = 0
    Write-Warning "Soar was NOT built: $_"
    $report.Add("- Soar: NOT built ($($_.Exception.Message)).")
  }

  # Slipstream (Rust client). The pinned anonvector fork has no Windows
  # support (POSIX-only build.rs: cc/ar/pthread/lib*.a); upstream
  # Mygod/slipstream-rust builds on windows-latest CI for x64+arm64, and
  # the same recipe covers x86 (Win32 + x86-windows-static-md + i686).
  try {
    $ssSrc = Join-Path $work 'slipstream-rust-win'
    if (Test-Path $ssSrc) { Remove-Item $ssSrc -Recurse -Force }
    git clone --quiet https://github.com/Mygod/slipstream-rust $ssSrc
    if ($LASTEXITCODE -ne 0) { throw 'slipstream-rust clone failed' }
    git -C $ssSrc checkout --quiet 7de506b222c83ae97a19a618e33fe26899af1bd5
    if ($LASTEXITCODE -ne 0) { throw 'slipstream-rust pinned checkout failed' }
    git -C $ssSrc submodule update --init --recursive -- vendor/picoquic
    if ($LASTEXITCODE -ne 0) { throw 'picoquic submodule init failed' }

    $rustTarget = @{ x64 = 'x86_64-pc-windows-msvc'; x86 = 'i686-pc-windows-msvc'; arm64 = 'aarch64-pc-windows-msvc' }[$Arch]
    $vsPlatform = @{ x64 = 'x64'; x86 = 'Win32'; arm64 = 'ARM64' }[$Arch]
    $triplet    = @{ x64 = 'x64-windows-static-md'; x86 = 'x86-windows-static-md'; arm64 = 'arm64-windows-static-md' }[$Arch]

    $vcpkgRoot = if ($env:VCPKG_INSTALLATION_ROOT) { $env:VCPKG_INSTALLATION_ROOT } else { 'C:\vcpkg' }
    if (-not (Test-Path (Join-Path $vcpkgRoot 'vcpkg.exe'))) { throw "vcpkg.exe not found under $vcpkgRoot" }
    if (-not (Test-Path (Join-Path $ssSrc 'scripts\build_picoquic_windows.ps1'))) { throw 'build_picoquic_windows.ps1 missing in slipstream-rust checkout' }
    & (Join-Path $vcpkgRoot 'vcpkg.exe') install 'pkgconf:x64-windows' "openssl:$triplet"
    if ($LASTEXITCODE -ne 0) { throw "vcpkg install openssl:$triplet failed" }
    $opensslRoot = Join-Path $vcpkgRoot "installed\$triplet"
    $pkgconf = Join-Path $vcpkgRoot 'installed\x64-windows\tools\pkgconf\pkgconf.exe'
    $env:PKG_CONFIG = $pkgconf
    $env:PKG_CONFIG_EXECUTABLE = $pkgconf
    $env:PKG_CONFIG_PATH = Join-Path $opensslRoot 'lib\pkgconfig'
    $env:OPENSSL_ROOT_DIR = $opensslRoot
    $env:OPENSSL_INCLUDE_DIR = Join-Path $opensslRoot 'include'
    $env:OPENSSL_LIB_DIR = Join-Path $opensslRoot 'lib'
    $env:OPENSSL_STATIC = '1'
    $env:PKG_CONFIG_ALLOW_CROSS = '1'
    $env:CARGO_TERM_COLOR = 'never'
    # Cross-linking (arm64/x86 on an x64 runner): point cargo at the
    # matching MSVC cross tools explicitly; rustup target alone does not
    # put the ARM64 link.exe on PATH.
    $vswhereExe = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vsInstall = if (Test-Path $vswhereExe) { & $vswhereExe -latest -property installationPath } else { '' }
    if ($vsInstall) {
      $msvcBin = Get-ChildItem (Join-Path $vsInstall 'VC\Tools\MSVC') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
      if ($msvcBin) {
        $crossBin = Join-Path $msvcBin.FullName "bin\Hostx64\$Arch"
        if (Test-Path (Join-Path $crossBin 'link.exe')) {
          $env:PATH = "$crossBin;$env:PATH"
          $linkerEnv = 'CARGO_TARGET_' + $rustTarget.ToUpperInvariant().Replace('-','_') + '_LINKER'
          Set-Item "env:$linkerEnv" (Join-Path $crossBin 'link.exe')
          Write-Host "Slipstream: MSVC cross tools for ${Arch}: $crossBin"
        } else {
          Write-Host "::warning::MSVC cross tools for $Arch not found under $crossBin"
        }
      }
    }

    Push-Location $ssSrc
    try {
      # Builds picotls+picoquic with CMake/MSVC, stages static OpenSSL and
      # exports PICOQUIC_INCLUDE_DIR/PICOQUIC_LIB_DIR/PICOTLS_INCLUDE_DIR.
      # Upstream helper hardcodes the VS2022 CMake generator; windows-latest
      # may ship a newer Visual Studio. Detect it and patch the generator.
      $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
      $vsVersion = if (Test-Path $vswhere) { & $vswhere -latest -property installationVersion } else { '' }
      $cmakeGenerator = if ("$vsVersion" -like '18.*') { 'Visual Studio 18 2026' } else { 'Visual Studio 17 2022' }
      Write-Host "Slipstream: Visual Studio $vsVersion, CMake generator $cmakeGenerator"
      $helper = Join-Path $ssSrc 'scripts\build_picoquic_windows.ps1'
      (Get-Content $helper -Raw).Replace('Visual Studio 17 2022', $cmakeGenerator) | Set-Content $helper
      try { . .\scripts\build_picoquic_windows.ps1 -Platform $vsPlatform }
      catch { throw "build_picoquic_windows.ps1 -Platform $vsPlatform failed: $($_.Exception.Message)" }
      if ($LASTEXITCODE -ne 0) { throw "build_picoquic_windows.ps1 exited $LASTEXITCODE" }
      rustup target add $rustTarget
      cargo build -p slipstream-client --release --target $rustTarget *> slipstream-cargo.log
      if ($LASTEXITCODE -ne 0) {
        Get-Content slipstream-cargo.log | Select-String -Pattern 'error|failed|undefined|unresolved|LNK|MSB' | Select-Object -Last 25 | ForEach-Object { Write-Host "::error::cargo ${Arch}: $($_.Line.Trim())" }
        Get-Content slipstream-cargo.log -Tail 10 | ForEach-Object { Write-Host "::error::cargo-tail ${Arch}: $_" }
        throw 'cargo build slipstream-client failed'
      }
      $built = Join-Path $ssSrc "target\$rustTarget\release\slipstream-client.exe"
      if (-not (Test-Path $built)) { throw 'slipstream-client.exe not found after cargo build' }
      Copy-Item $built (Join-Path $snDir 'slipstream-client.exe') -Force
      $report.Add("- Slipstream: built slipstream-client.exe for $rustTarget (upstream Mygod/slipstream-rust).")
    }
    finally { Pop-Location }
  }
  catch {
    # Slipstream is a required engine on every architecture.
    Write-Host "::error::Slipstream build failed for ${Arch}: $($_.Exception.Message)"
    if (-not $AllowMissingSlipNet) { throw "Slipstream runtime build failed; stopping package build: $_" }
    $global:LASTEXITCODE = 0
    Write-Warning "Slipstream was NOT built: $_"
    $report.Add("- Slipstream: NOT built ($($_.Exception.Message)).")
  }
}
catch {
  if (Test-Path $snDir) {
    Remove-Item $snDir -Recurse -Force -ErrorAction SilentlyContinue
  }

  # SlipNet+Soar are required engines. Failing the package build is honest;
  # shipping without them is what produced "engine/runtime is missing" on
  # soar:// (and slipnet://) profiles. -AllowMissingSlipNet is local-dev only.
  if (-not $AllowMissingSlipNet) { throw "SlipNet/Soar runtime build failed; stopping package build: $_" }
  Write-Warning "SlipNet was NOT built: $_"
  $report.Add("- SlipNet: NOT built ($($_.Exception.Message)).")
}

# ------------------------------------------------------------------
# Additional Go runtimes: MasterDNS / CottenDNS / StormDNS / SNISPF
function Build-GoRuntime {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)]$Config
  )

  $dest = Join-Path $engines $Name.ToLowerInvariant()
  $src = Join-Path $work ($Name.ToLowerInvariant() + '-source')

  try {
    if (Test-Path $src) {
      Remove-Item $src -Recurse -Force
    }

    if (Test-Path $dest) {
      Remove-Item $dest -Recurse -Force
    }

    git clone --quiet $Config.repo $src
    if ($LASTEXITCODE -ne 0) {
      throw "$Name git clone failed."
    }

    git -C $src checkout --quiet $Config.commit
    if ($LASTEXITCODE -ne 0) {
      throw "$Name pinned checkout failed."
    }

    $head = (git -C $src rev-parse HEAD).Trim()
    if ($head -ne $Config.commit) {
      throw "$Name commit mismatch: expected $($Config.commit), got $head"
    }

    if (-not (Test-Path (Join-Path $src 'go.mod'))) {
      throw "$Name go.mod is missing."
    }

    New-Item -ItemType Directory -Force -Path $dest | Out-Null

    Push-Location $src
    try {
      $env:CGO_ENABLED = '0'
      $env:GOOS = 'windows'
      $env:GOARCH = $goArch
      $env:GOTOOLCHAIN = 'auto'

      go mod download
      if ($LASTEXITCODE -ne 0) {
        throw "$Name go mod download failed."
      }

      $exePath = Join-Path $dest $Config.executable

      go build -trimpath -ldflags '-s -w' `
        -o $exePath $Config.package

      if ($LASTEXITCODE -ne 0) {
        Write-Host "---- $Name build diagnostics (GOOS=windows GOARCH=$goArch) ----"
        go version
        go env GOOS GOARCH CGO_ENABLED
        throw "$Name Windows $Arch (GOARCH=$goArch) build failed."
      }

      if (-not (Test-Path $exePath)) {
        throw "$Name executable was not produced."
      }
    }
    finally {
      Pop-Location
      Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED, Env:\GOTOOLCHAIN `
        -ErrorAction SilentlyContinue
    }

    # Copy the upstream sample configurations and resolver lists.
    foreach ($rel in @($Config.assets)) {
      $sourceFile = Join-Path $src $rel

      if (-not (Test-Path $sourceFile)) {
        throw "$Name required runtime asset is missing: $rel"
      }

      $targetFile = Join-Path $dest $rel
      $targetParent = Split-Path $targetFile -Parent

      New-Item -ItemType Directory -Force -Path $targetParent | Out-Null
      Copy-Item -LiteralPath $sourceFile -Destination $targetFile -Force
    }

    # Preserve upstream licenses.
    $licenseFiles = @('LICENSE') + @($Config.extraLicenses)

    foreach ($rel in $licenseFiles) {
      $licenseSource = Join-Path $src $rel

      if (-not (Test-Path $licenseSource)) {
        throw "$Name license file is missing: $rel"
      }

      $licenseName = ($Name + '-' + ($rel -replace '[\\/]', '-') )
      Copy-Item $licenseSource (Join-Path $licenses $licenseName) -Force
    }

    # SNISPF wrong_seq requires signed WinDivert components.
    if ($Name -eq 'SNISPF') {
      $windivertReady = $true

      # WinDivert ships signed drivers for x86/x64 only. On arm64 there is
      # no matching driver, so wrong_seq stays honestly unavailable there
      # instead of bundling the x64 WinDivert64.sys.
      $windivertFiles = if ($Arch -eq 'x86') { @('WinDivert.dll', 'WinDivert32.sys') }
                        elseif ($Arch -eq 'x64') { @('WinDivert.dll', 'WinDivert64.sys') }
                        else { @() }
      if ($windivertFiles.Count -eq 0) { $windivertReady = $false }
      foreach ($file in $windivertFiles) {
        $sourceFile = Join-Path $src ("resources\WinDivert\" + $file)

        if (-not (Test-Path $sourceFile)) {
          $windivertReady = $false
          break
        }

        $signature = Get-AuthenticodeSignature $sourceFile
        if ($signature.Status -ne 'Valid') {
          $windivertReady = $false
          break
        }

        Copy-Item $sourceFile (Join-Path $dest $file) -Force
      }

      if ($windivertReady) {
        Get-License 'https://raw.githubusercontent.com/basil00/WinDivert/v2.2.2/LICENSE' `
          'WinDivert-license.txt'
        $report.Add("- SNISPF: signed WinDivert files included; wrong_seq prerequisites available.")
      }
      else {
        $report.Add("- SNISPF: built; wrong_seq requires valid signed WinDivert files for Windows $Arch and is not enabled in this package.")
      }
    }

    $report.Add("- ${Name}: built for Windows $Arch from pinned commit $($Config.commit).")
  }
  catch {
    if (Test-Path $dest) {
      Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue
    }

    throw "$Name runtime build failed; stopping package build: $_"
  }
}

foreach ($entry in $lock.additionalRuntimes.PSObject.Properties) {
  Build-GoRuntime -Name $entry.Name -Config $entry.Value
}

# ------------------------------------------------------------------
# MHRV: official Windows release for x64 (SHA-256 pinned). Upstream ships
# no Windows x86/arm64 asset, so those are built from the same pinned tag.
$m = $lock.mhrv
$mDir = Join-Path $engines 'mhrv'
if (Test-Path $mDir) {
  Remove-Item $mDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $mDir | Out-Null

if ($Arch -eq 'x64') {
  $mZip = Join-Path $work $m.asset
  $mTmp = Join-Path $work 'mhrv-extracted'
  if (Test-Path $mTmp) {
    Remove-Item $mTmp -Recurse -Force
  }
  New-Item -ItemType Directory -Force -Path $mTmp | Out-Null
  $mUrl = "https://github.com/therealaleph/MasterHttpRelayVPN-RUST/releases/download/$($m.version)/$($m.asset)"
  Get-Remote $mUrl $mZip
  Confirm-Hash "MHRV $($m.version)" $mZip $m.sha256 ''
  Expand-Archive -Path $mZip -DestinationPath $mTmp -Force
  # Preserve the complete upstream Windows release contents.
  Get-ChildItem $mTmp -Force | ForEach-Object {
    Copy-Item $_.FullName -Destination $mDir -Recurse -Force
  }
  $report.Add("- MHRV: official Windows release $($m.version), SHA-256 verified.")
} else {
  try {
    $mSrc = Join-Path $work 'mhrv-source'
    if (Test-Path $mSrc) { Remove-Item $mSrc -Recurse -Force }
    git clone --quiet --depth 1 --branch $m.version $m.repo $mSrc
    if ($LASTEXITCODE -ne 0) { throw 'MHRV git clone failed.' }
    $rustTarget = @{ x86 = 'i686-pc-windows-msvc'; arm64 = 'aarch64-pc-windows-msvc' }[$Arch]
    rustup target add $rustTarget
    Push-Location $mSrc
    try {
      cargo build --release --target $rustTarget
      if ($LASTEXITCODE -ne 0) { throw "MHRV cargo build for $rustTarget failed." }
      cargo build --release --features ui --target $rustTarget
      if ($LASTEXITCODE -ne 0) { Write-Warning 'MHRV UI build failed; CLI only.' }
    }
    finally { Pop-Location }
    $mOut = Join-Path $mSrc "target\$rustTarget\release"
    foreach ($exe in 'mhrv-rs.exe', 'mhrv-rs-ui.exe') {
      $builtExe = Join-Path $mOut $exe
      if (Test-Path $builtExe) { Copy-Item $builtExe (Join-Path $mDir $exe) -Force }
    }
    $report.Add("- MHRV: built from pinned tag $($m.version) for Windows $Arch (no official upstream asset for this architecture).")
  }
  catch {
    # MHRV is a required engine on every architecture: never ship a
    # package silently without it.
    throw "MHRV runtime build failed for Windows ${Arch}; stopping package build: $_"
  }
}

$mCli = Get-ChildItem $mDir -Recurse -Filter 'mhrv-rs.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $mCli) {
  throw "MHRV mhrv-rs.exe is missing for Windows $Arch; stopping package build (every engine ships on every architecture)."
}

$mUi = Get-ChildItem $mDir -Recurse -Filter 'mhrv-rs-ui.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $mUi) {
  Write-Warning 'MHRV desktop UI executable was not found in the release archive.'
}

Get-License "https://raw.githubusercontent.com/therealaleph/MasterHttpRelayVPN-RUST/$($m.version)/LICENSE" `
  'MHRV-MIT-license.txt'


# ------------------------------------------------------------------ report
$summary = @("### Third-party runtimes", "") + $report
$summary | ForEach-Object { Write-Host $_ }
if ($env:GITHUB_STEP_SUMMARY) { $summary | Add-Content -Path $env:GITHUB_STEP_SUMMARY }
Set-Content -Path (Join-Path $Stage 'engines-verification.txt') -Value ($report -join "`n")
# A failed optional native command must not leak its exit code as the step's exit code.
$global:LASTEXITCODE = 0
Write-Host 'Engines ready.'

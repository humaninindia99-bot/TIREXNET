<# Writes the TIREXNET application icon (same mark as the Android launcher icon: burgundy tile, cream hexagon with a T). #>
param([Parameter(Mandatory=$true)][string]$Out)
$ErrorActionPreference = 'Stop'
try {
  $Out = [System.IO.Path]::GetFullPath($Out)
  $dir = [System.IO.Path]::GetDirectoryName($Out)
  if (-not [string]::IsNullOrEmpty($dir)) { [System.IO.Directory]::CreateDirectory($dir) | Out-Null }
  $src = Join-Path $PSScriptRoot 'tirexnet.ico'
  if (-not (Test-Path -LiteralPath $src)) { throw "Icon source not found: $src" }
  if ([System.IO.Path]::GetFullPath($src) -ne $Out) { Copy-Item -LiteralPath $src -Destination $Out -Force }
  $len = (Get-Item -LiteralPath $Out).Length
  if ($len -lt 1000) { throw "Icon too small ($len bytes)" }
  $bytes = [System.IO.File]::ReadAllBytes($Out)
  $reserved = [BitConverter]::ToUInt16($bytes, 0)
  $type = [BitConverter]::ToUInt16($bytes, 2)
  $count = [BitConverter]::ToUInt16($bytes, 4)
  if ($reserved -ne 0) { throw "Reserved=$reserved (expected 0)" }
  if ($type -ne 1) { throw "Type=$type (expected 1)" }
  if ($count -ne 6) { throw "ImageCount=$count (expected 6)" }
  Write-Host "Icon written and validated: $Out ($len bytes, $count images)"
  exit 0
} catch { Write-Error $_.Exception.Message; exit 1 }

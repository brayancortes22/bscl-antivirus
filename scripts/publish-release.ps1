param(
  [Parameter(Mandatory = $true)][string]$Version,
  [string]$Repo = "brayancortes22/bscl-antivirus",
  [string]$TargetDir = "C:\bscl-target\x86_64-pc-windows-gnu\release\bundle\nsis"
)

$ErrorActionPreference = "Stop"
$tag = "v$Version"
$srcExe = Join-Path $TargetDir "BSCL Antivirus_${Version}_x64-setup.exe"
$srcSig = "$srcExe.sig"
if (-not (Test-Path $srcExe) -or -not (Test-Path $srcSig)) {
  throw "Missing installer or .sig at $srcExe"
}

$staging = Join-Path $env:TEMP "bscl_release_$Version"
New-Item -ItemType Directory -Path $staging -Force | Out-Null
$assetName = "BSCL-Antivirus-$Version-x64-setup.exe"
$dstExe = Join-Path $staging $assetName
$dstSig = "$dstExe.sig"
Copy-Item $srcExe $dstExe -Force
Copy-Item $srcSig $dstSig -Force

$sigText = (Get-Content $dstSig -Raw).Trim()
$latest = @{
  version   = $Version
  notes     = "Release $tag de BSCL Antivirus (actualización firmada Ed25519)."
  pub_date  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  platforms = @{
    "windows-x86_64" = @{
      signature = $sigText
      url       = "https://github.com/$Repo/releases/download/$tag/$assetName"
    }
  }
} | ConvertTo-Json -Depth 4
$latestPath = Join-Path $staging "latest.json"
[System.IO.File]::WriteAllText($latestPath, $latest, [System.Text.UTF8Encoding]::new($false))

$releaseNotes = 'Instalador oficial Windows x64 (`currentUser`, firma Ed25519 + auto-actualizador `latest.json`).'
gh release create $tag $dstExe $dstSig $latestPath --repo $Repo --target production --title "BSCL Antivirus $tag (Windows x64)" --notes $releaseNotes --latest

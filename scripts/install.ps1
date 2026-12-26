$ErrorActionPreference = "Stop"
$BaseUrl = if ($env:MEX_GATEWAY) { $env:MEX_GATEWAY.TrimEnd('/') } else { "https://7mex.ai" }
$BinDir = Join-Path $env:LOCALAPPDATA "7mex\bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

$Dst = Join-Path $BinDir "7mex.exe"
$Url = "$BaseUrl/download/7mex-windows-amd64.exe"
Write-Host "Installing 7mex (windows-amd64) from $Url ..."
Invoke-WebRequest -Uri $Url -OutFile $Dst -UseBasicParsing

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $UserPath) { $UserPath = "" }
if (($UserPath -split ';') -notcontains $BinDir) {
    $NewPath = if ($UserPath.Length -gt 0) { "$UserPath;$BinDir" } else { $BinDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
}
if (($env:Path -split ';') -notcontains $BinDir) {
    $env:Path = "$BinDir;$env:Path"
}

Write-Host "Installed 7mex -> $Dst"
& $Dst --version

#!/usr/bin/env pwsh
# Installs the Xipher command line into ~\.xipher\bin, or into $env:XIPHER_INSTALL\bin.
#
#   irm https://xipher.org/install/install.ps1 | iex
#   $v="1.2.3"; irm https://xipher.org/install/install.ps1 | iex

# Everything is in a function, so nothing happens before the whole script is here, and nothing stays behind in the terminal.
function Install-Xipher($Version) {
  $ErrorActionPreference = 'Stop'
  # Drawing the progress makes downloads many times slower in Windows PowerShell.
  $ProgressPreference = 'SilentlyContinue'

  # PowerShell can run on another processor that the computer only imitates. The registry knows the real one.
  $Machine = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
  $Arch = switch ($Machine) {
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { throw "There is no program for Windows on $Machine." }
  }
  $Archive = "xipher_windows_$Arch.zip"
  $Releases = 'https://github.com/shibme/xipher/releases'
  $From = if ($Version) { "$Releases/download/v$($Version -replace '^v', '')" } else { "$Releases/latest/download" }
  $Root = if ($env:XIPHER_INSTALL) { $env:XIPHER_INSTALL } else { Join-Path $HOME '.xipher' }
  $Bin = Join-Path $Root 'bin'
  $Program = Join-Path $Bin 'xipher.exe'

  $Work = Join-Path ([System.IO.Path]::GetTempPath()) "xipher-$([Guid]::NewGuid())"
  New-Item $Work -ItemType Directory | Out-Null
  try {
    $Zip = Join-Path $Work $Archive
    $List = Join-Path $Work 'checksums.txt'
    Write-Output "Downloading $From/$Archive"
    Invoke-WebRequest "$From/$Archive" -OutFile $Zip -UseBasicParsing

    # A download can break off or arrive damaged. Nobody should run such a program.
    try { Invoke-WebRequest "$From/xipher_checksums.txt" -OutFile $List -UseBasicParsing } catch { Write-Output 'This version has no checksums, so the download is not checked.' }
    if (Test-Path $List) {
      $Expected = Get-Content $List | ForEach-Object { , ($_ -split '\s+') } | Where-Object { $_[1] -eq $Archive } | ForEach-Object { $_[0] }
      if ((Get-FileHash $Zip -Algorithm SHA256).Hash -ne $Expected) { throw 'The download is damaged. Please try again.' }
    }

    Expand-Archive $Zip $Work -Force
    New-Item $Bin -ItemType Directory -Force | Out-Null
    Move-Item (Join-Path $Work 'xipher.exe') $Program -Force
  } finally {
    Remove-Item $Work -Recurse -Force
  }
  Write-Output "Installed Xipher as $Program"

  $User = [System.EnvironmentVariableTarget]::User
  $Path = [System.Environment]::GetEnvironmentVariable('Path', $User)
  if (";$Path;" -notlike "*;$Bin;*") {
    [System.Environment]::SetEnvironmentVariable('Path', "$Path;$Bin", $User)
    $env:Path += ";$Bin"
  }
  Write-Output 'See what it can do: xipher --help'
}

Install-Xipher $(if ($Args.Length -eq 1) { $Args[0] } else { $v })

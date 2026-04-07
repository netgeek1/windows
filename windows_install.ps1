# ───────────────────────────────────────────────
# Ensure script is running as Administrator
# ───────────────────────────────────────────────
function Ensure-Admin {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
        Write-Output "Restarting script with administrative privileges..."
        Start-Process powershell.exe "-ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
        exit
    }
}
Ensure-Admin

# ───────────────────────────────────────────────
# Set TLS and disable progress bar
# ───────────────────────────────────────────────

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'


# ───────────────────────────────────────────────
# Install Notepad++
# ───────────────────────────────────────────────
  # Set TLS support for Powershell and parse the JSON request
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $npp = Invoke-WebRequest -UseBasicParsing 'https://api.github.com/repos/notepad-plus-plus/notepad-plus-plus/releases/latest' | ConvertFrom-Json

  # Get the download URL from the JSON object
  $nppPackage = "x64.exe"

  $dlUrl = $npp.assets | where { $_.name.Contains($nppPackage) -and !$_.name.Contains(".sig")} | Select -ExpandProperty browser_download_url

  # Get the file name
  $outfile = $npp.assets | where { $_.name.Contains($nppPackage) -and !$_.name.Contains(".sig")} | Select -ExpandProperty name

  # Get the current directory and build the installer path
  $cwd = (Get-Location).Path 
  $installerPath = Join-Path $cwd $outfile

  Write-Host "Silently Installing $($npp.name)... Please wait..."

  # Start the download and save the file to the installerpath
  Invoke-WebRequest -UseBasicParsing $dlUrl -OutFile $installerPath

  # Silently install NotepadPlusPlus then remove the downloaded item
  Start-Process -FilePath $installerPath -Args "/S" -Verb RunAs -Wait
  Remove-Item $installerPath

# ───────────────────────────────────────────────
# Install Chrome
# ───────────────────────────────────────────────
  Write-Host "Silently Installing Chrome... Please wait..."
  $LocalTempDir = $env:TEMP; $ChromeInstaller = "ChromeSetup.exe"; (new-object System.Net.WebClient).DownloadFile('https://dl.google.com/chrome/install/latest/chrome_installer.exe', "$LocalTempDir\$ChromeInstaller"); & Start-Process "$LocalTempDir\$ChromeInstaller" -argumentlist "/silent /install" -wait ; $Process2Monitor =  "ChromeInstaller"; Do { $ProcessesFound = Get-Process | ?{$Process2Monitor -contains $_.Name} | Select-Object -ExpandProperty Name; If ($ProcessesFound) { "Still running: $($ProcessesFound -join ', ')" | Write-Host; Start-Sleep -Seconds 2 } else { rm "$LocalTempDir\$ChromeInstaller" -ErrorAction SilentlyContinue -Verbose } } Until (!$ProcessesFound)

# ───────────────────────────────────────────────
# Install Firefox
# ───────────────────────────────────────────────
  Write-Host "Silently Installing Firefox... Please wait..."
  $LocalTempDir = $env:TEMP; $FirefoxInstaller = "FirefoxSetup.exe"; (new-object System.Net.WebClient).DownloadFile('https://download.mozilla.org/?product=firefox-latest&os=win64&lang=en-US', "$LocalTempDir\$FirefoxInstaller"); & Start-Process "$LocalTempDir\$FirefoxInstaller" -argumentlist "/S" -wait ; $Process2Monitor =  "FirefoxInstaller"; Do { $ProcessesFound = Get-Process | ?{$Process2Monitor -contains $_.Name} | Select-Object -ExpandProperty Name; If ($ProcessesFound) { "Still running: $($ProcessesFound -join ', ')" | Write-Host; Start-Sleep -Seconds 2 } else { rm "$LocalTempDir\$FirefoxInstaller" -ErrorAction SilentlyContinue -Verbose } } Until (!$ProcessesFound)

# ───────────────────────────────────────────────
# Install DuckDuckGo via Winget
# ───────────────────────────────────────────────
winget install --id=DuckDuckGo.DesktopBrowser -e --accept-package-agreements --accept-source-agreements

# ───────────────────────────────────────────────
# Run Decrapifier
# ───────────────────────────────────────────────
  Write-Host "Running Decrapfier... Please wait..."
  $DecrapPS = "decrap_22H2.ps1"
  $LocalTempDir = $env:TEMP; $DecrapifyInstaller = "Decrapify22H2.zip"; (new-object System.Net.WebClient).DownloadFile('https://www.askwoody.com/wp-content/uploads/2023/03/decrap_22H2.zip', "$LocalTempDir\$DecrapifyInstaller"); & Expand-Archive -Path "$LocalTempDir\$DecrapifyInstaller" -DestinationPath "$LocalTempDir\"; Write-Host; Start-Sleep -Seconds 2; rm "$LocalTempDir\$DecrapifyInstaller" -ErrorAction SilentlyContinue -Verbose

  # Add content below to end of Decrapify script
  $contentToAdd = @'
  
  #Miscellaneous Cleanup Function
  #Unpin Store and Edge icons from Taskbar
  #See https://stackoverflow.com/questions/45152335/unpin-the-microsoft-edge-and-store-taskbar-shortcuts-programmatically (post 3)
	  Write-Host "***Unpinning the Store and Edge icons from the Taskbar...***"
	  $appnames = "^Microsoft Edge$|^Microsoft Store$"
	  ((New-Object -Com Shell.Application).NameSpace('shell:::{4234d49b-0245-4df3-b780-3893943456e1}').Items() |
	  Where-Object{ $_.Name -match $appnames }).Verbs() |
	  Where-Object{ $_.Name.replace('&', '') -match 'Unpin from taskbar' } |
	  ForEach-Object{ $_.DoIt(); $exec = $true }
'@

  Add-Content "$LocalTempDir\$DecrapPS" "$contentToAdd"
  # Start Notepad++ "$LocalTempDir\$DecrapPS"; $Process2Monitor =  "Notepad++"; Do { $ProcessesFound = Get-Process | ?{$Process2Monitor -contains $_.Name} | Select-Object -ExpandProperty Name; If ($ProcessesFound) { "Still running: $($ProcessesFound -join ', ')" | Write-Host; Start-Sleep -Seconds 2 } else { Write-Host } } Until (!$ProcessesFound)

  & "$LocalTempDir\$DecrapPS"

  Start-Sleep -Seconds 2; rm "$LocalTempDir\$DecrapPS"

  Write-Host ""
  Write-Host "*******Remember to set your execution policy back!  Set-Executionpolicy restricted is the Windows 10 default.*******"
  Write-Host "*******Reboot your computer now!*******"
  
Start-Sleep -s 5

# ───────────────────────────────────────────────
# Install 7-zip
# ───────────────────────────────────────────────
# Scrape the download page to find the download URL for the latest version of 7-zip (look for 64-bit version)
$dlurl = 'https://7-zip.org/' + (Invoke-WebRequest -UseBasicParsing -Uri 'https://7-zip.org/' | Select-Object -ExpandProperty Links | Where-Object {($_.outerHTML -match 'Download')-and ($_.href -like "a/*") -and ($_.href -like "*-x64.exe")} | Select-Object -First 1 | Select-Object -ExpandProperty href)
# modified to work without IE
# above code from: https://perplexity.nl/windows-powershell/installing-or-updating-7-zip-using-powershell/

# Define the path to download the installer
$installerPath = Join-Path $env:TEMP (Split-Path $dlurl -Leaf)

# Download the installer
Write-Host "Downloading 7-zip installer..."
Invoke-WebRequest $dlurl -OutFile $installerPath

# Install 7-zip silently
Write-Host "Installing 7-zip..."
Start-Process -FilePath $installerPath -Args "/S" -Verb RunAs -Wait

# Clean up the installer
Write-Host "Cleaning up..."
Remove-Item $installerPath

# ───────────────────────────────────────────────
# Install WinRAR
# ───────────────────────────────────────────────
# Scrape the download page to find the download URL for the latest version of WinRAR (look for 64-bit version)
$dlurl = 'https://www.rarlab.com/' + (Invoke-WebRequest -UseBasicParsing -Uri 'https://www.rarlab.com/download.htm' | Select-Object -ExpandProperty Links | Where-Object {($_.href -match "winrar-x64-\d+\.exe")} | Select-Object -First 1 | Select-Object -ExpandProperty href)
# modified to work without IE
# above code from: https://perplexity.nl/windows-powershell/installing-or-updating-7-zip-using-powershell/

# Define the path to download the installer
$installerPath = Join-Path $env:TEMP (Split-Path $dlurl -Leaf)

# Download the installer
Write-Host "Downloading 7-zip installer..."
Invoke-WebRequest $dlurl -OutFile $installerPath

# Install WinRAR silently
Write-Host "Installing WinRAR..."
Start-Process -FilePath $installerPath -ArgumentList "/S" -Wait

# Clean up the installer
Write-Host "Cleaning up..."
Remove-Item $installerPath


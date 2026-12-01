$exe = 'D:/Moved/downpour/downpour v2/artifacts/run-gui/Downpour.Desktop.exe'
Write-Output "EXE exists: $(Test-Path $exe)"
Write-Output "Has dotnet: $(Get-Command dotnet -ErrorAction SilentlyContinue)"
$runtimes = Get-ChildItem 'C:\Program Files\dotnet\shared' | Where-Object { $_.Name -like 'Microsoft.NETCore.App*' -or $_.Name -like 'Microsoft.AspNetCore.App*' }
Write-Output "Runtimes: $($runtimes.Name -join ', ')"
$dotnetVer = dotnet --version 2>$null
Write-Output "dotnet version: $dotnetVer"
Write-Output "---"
$info = & 'C:\Program Files\dotnet\dotnet.exe' "list-app" --verbose 2>$null
Write-Output $info
$exe = 'D:/Moved/downpour/downpour v2/artifacts/run-gui/Downpour.Desktop.exe'
Write-Output "EXE exists: $(Test-Path $exe)"

Write-Output "--- dotnet runtimes ---"
& 'C:\Program Files\dotnet\dotnet.exe' list-runtimes 2>&1

Write-Output "--- try running exe via dotnet ---"
& 'C:\Program Files\dotnet\dotnet.exe' "$exe" 2>&1 | Write-Output ""

Write-Output "--- exit code ---"
Write-Output "Last exit code: $?"
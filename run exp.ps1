$exe = 'D:/Moved/downpour/downpour v2/artifacts/run-gui/Downpour.Desktop.exe'
Write-Output "Attempting to launch: $exe"
Write-Output "EXE exists: $(Test-Path $exe)"

# Try launching with powershell
Write-Output "--- Launch attempt 1: powershell Start-Process ---"
$error.Clear()
$proc = Start-Process -FilePath $exe -ArgumentList "" -NoNewWindow -Wait -PassThru 2>&1
Write-Output "Process: $proc"
Write-Output "Exit code: $($proc.ExitCode)"

Write-Output "--- Launch attempt 2: directly ---"
$exitCode = 0
try {
    $result = & $exe 2>&1
    Write-Output "Direct result: $result"
} catch {
    Write-Output "Direct error: $($_.Exception.Message)"
    $exitCode = $LASTEXITCODE
}
Write-Output "Exit code 2: $exitCode"
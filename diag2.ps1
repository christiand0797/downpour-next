$exe = 'D:/Moved/downpour/downpour v2/artifacts/run-gui/Downpour.Desktop.exe'
Write-Output "========== DIAGNOSTICS =========="
Write-Output "EXE path: $exe"
Write-Output "EXE exists: $(Test-Path $exe)"
Write-Output ""

# Check .NET runtimes
Write-Output "--- .NET Runtimes ---"
$sharedDir = "C:\Program Files\dotnet\shared"
if (Test-Path $sharedDir) {
    $runtimes = Get-ChildItem $sharedDir | Where-Object { $_.PsIsContainer }
    Write-Output "Shared folders: $($runtimes.Name -join ', ')"
    
    foreach $rt in $runtimes {
        $runtimePath = Join-Path $rt.FullName "Microsoft.NETCore.App"
        if (Test-Path $runtimePath) {
            $ver = (Get-ChildItem $runtimePath | Sort-Object {[double]($_.Name -replace '^\D+', '')} | Select-Object -Last 1).Name
            Write-Output "  $rt: $ver"
        }
    }
} else {
    Write-Output "Shared dir not found: $sharedDir"
}

Write-Output ""
Write-Output "--- dotnet CLI ---"
$dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
if ($dotnetCmd) {
    Write-Output "dotnet path: $($dotnetCmd.Path)"
    Write-Output "dotnet version: $($dotnetCmd.Version)"
    # Try to list apps
    Write-Output "Trying dotnet list..."
    & $dotnetCmd "list-runtimes" 2>&1 | Write-Output ""
} else {
    Write-Output "dotnet not found in PATH"
}

Write-Output ""
Write-Output "--- File association ---"
# Check if .exe has a proper app association
$assoc = Get-Association .exe 2>$null
Write-Output "Assoc: $assoc"

Write-Output ""
Write-Output "--- Executable type ---"
# Check if it's a .NET executable
$bytes = [System.IO.File]::ReadAllBytes($exe)
if ($bytes[0..4] -eq [byte[]]@{0x28;0x00;0x00;0x00;0x00}) {
    Write-Output "PE32+ (64-bit)"
} elseif ($bytes[0..2] -eq [byte[]]@{0xEB;0x03}) {
    Write-Output "PE32 (32-bit)"
} else {
    $hex = [BitConverter]::ToString($bytes[0..4])
    Write-Output "First bytes: $hex (unknown format)"
}

Write-Output ""
Write-Output "--- Attempt to run with dotnet host ---"
try {
    $result = & 'C:\Program Files\dotnet\dotnet.exe' "$exe" 2>&1
    Write-Output "dotnet host result: $result"
} catch {
    Write-Output "dotnet host failed: $_"
}
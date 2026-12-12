# Build the 32-bit J2534 bridge with the .NET Framework compiler that ships
# with Windows. Output: j2534_bridge.exe next to this script (not tracked in git).
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc  = "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\csc.exe"   # 32-bit Framework folder
if (-not (Test-Path $csc)) { throw "csc.exe not found at $csc" }
& $csc /nologo /platform:x86 /optimize+ /target:exe "/out:$here\j2534_bridge.exe" "$here\j2534_bridge.cs"
if ($LASTEXITCODE -ne 0) { throw "build failed" }
Write-Host "built $here\j2534_bridge.exe"

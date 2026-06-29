$dll = "x64\Release\hwid_spoofer_steam.dll"
$out = "injector\spoofer.h"

$bytes = [System.IO.File]::ReadAllBytes($dll)
$sb = [System.Text.StringBuilder]::new()
[void]$sb.AppendLine("unsigned char spoofer[$($bytes.Length)] = {")
for ($i = 0; $i -lt $bytes.Length; $i += 12) {
    $end = [Math]::Min($i + 11, $bytes.Length - 1)
    $chunk = $bytes[$i..$end] | ForEach-Object { "0x{0:X2}" -f $_ }
    $suffix = if ($end -eq $bytes.Length - 1) { "" } else { "," }
    [void]$sb.AppendLine("`t$($chunk -join ', ')$suffix")
}
[void]$sb.AppendLine("};")
[System.IO.File]::WriteAllText($out, $sb.ToString())
Write-Host "[+] $out updated ($($bytes.Length) bytes)"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
& $msbuild hwid_spoofer_steam.sln /p:Configuration=Release /p:Platform=x64 /m

if (Test-Path "tools\hardware_pool.json") {
    Copy-Item "tools\hardware_pool.json" "x64\Release\hardware_pool.json" -Force
    Write-Host "[+] hardware_pool.json copied to x64\Release\"
}

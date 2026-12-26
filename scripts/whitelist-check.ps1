# Whitelist connectivity checker for RU mobile/ISP networks (run with VPN OFF!)
# Tests official endpoints of Russian clouds & VPS providers on TCP:443.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\whitelist-check.ps1

$targets = @(
  @{Name="Yandex Cloud";     Host="yandex.cloud"},
  @{Name="Yandex Cloud API"; Host="api.cloud.yandex.net"},
  @{Name="VK Cloud";         Host="cloud.vk.com"},
  @{Name="VK Cloud (MCS)";   Host="mcs.mail.ru"},
  @{Name="Cloud.ru (Sber)";  Host="cloud.ru"},
  @{Name="MTS Cloud";        Host="cloud.mts.ru"},
  @{Name="Selectel";         Host="selectel.ru"},
  @{Name="Timeweb Cloud";    Host="timeweb.cloud"},
  @{Name="Beget";            Host="beget.com"},
  @{Name="FirstVDS";         Host="firstvds.ru"},
  @{Name="4VPS";             Host="4vps.su"},
  @{Name="VDSina";           Host="vdsina.ru"},
  @{Name="RUVDS";            Host="ruvds.com"},
  @{Name="SpaceWeb";         Host="sweb.ru"},
  @{Name="Current EU Node";  Host="13.143.66.78"}
)

Write-Host ("{0,-20} | {1,-22} | {2,-16} | {3}" -f "PROVIDER", "HOST", "IP", "RESULT")
Write-Host ("-" * 82)

foreach ($t in $targets) {
  $ip = $t.Host
  if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$null)) {
    $ip = try {
      ([System.Net.Dns]::GetHostAddresses($t.Host) |
        Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
        Select-Object -First 1).IPAddressToString
    } catch { "" }
  }
  if (-not $ip) {
    Write-Host ("{0,-20} | {1,-22} | {2,-16} | DNS_FAIL" -f $t.Name, $t.Host, "-")
    continue
  }
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $c = New-Object System.Net.Sockets.TcpClient
  $status = ""
  try {
    $ar = $c.BeginConnect($ip, 443, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne(2000, $false)) {
      $status = "TIMEOUT/BLOCKED"
    } else {
      $c.EndConnect($ar)
      $sw.Stop()
      $status = "OK ($($sw.ElapsedMilliseconds)ms)"
    }
  } catch {
    $sw.Stop()
    if ($_.Exception.InnerException -and $_.Exception.InnerException.Message -match "refused|отверг") {
      $status = "RST/REFUSED ($($sw.ElapsedMilliseconds)ms)"
    } else {
      $status = "ERR ($($sw.ElapsedMilliseconds)ms)"
    }
  } finally {
    $c.Close()
  }
  Write-Host ("{0,-20} | {1,-22} | {2,-16} | {3}" -f $t.Name, $t.Host, $ip, $status)
}

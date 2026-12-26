#!/usr/bin/env bash
# Whitelist connectivity checker for RU mobile/ISP networks (run with VPN OFF!)
# Tests official endpoints of Russian clouds & VPS providers on TCP:443.
# Usage: bash whitelist-check.sh
set -u

TARGETS=(
  "Yandex_Cloud|yandex.cloud"
  "Yandex_Cloud_API|api.cloud.yandex.net"
  "VK_Cloud|cloud.vk.com"
  "VK_Cloud_MCS|mcs.mail.ru"
  "Cloud_ru_Sber|cloud.ru"
  "MTS_Cloud|cloud.mts.ru"
  "Selectel|selectel.ru"
  "Timeweb_Cloud|timeweb.cloud"
  "Beget|beget.com"
  "FirstVDS|firstvds.ru"
  "4VPS|4vps.su"
  "VDSina|vdsina.ru"
  "RUVDS|ruvds.com"
  "SpaceWeb|sweb.ru"
  "Current_EU_Node|13.143.66.78"
)

printf "%-20s %-24s %-16s %s\n" "PROVIDER" "HOST" "STATUS" "RTT"
printf "%-20s %-24s %-16s %s\n" "--------" "----" "------" "---"

for entry in "${TARGETS[@]}"; do
  name="${entry%%|*}"
  host="${entry##*|}"
  out=$(curl -sk --connect-timeout 2 --max-time 3 -o /dev/null -w "%{http_code}|%{time_connect}" "https://${host}:443" 2>&1)
  rc=$?
  if [ "$rc" -eq 0 ]; then
    code="${out%%|*}"
    t="${out##*|}"
    ms=$(awk -v s="$t" 'BEGIN { printf "%.0fms", s*1000 }')
    printf "%-20s %-24s %-16s %s\n" "$name" "$host" "OK (HTTP $code)" "$ms"
  elif echo "$out" | grep -qi "Connection refused\|reset"; then
    printf "%-20s %-24s %-16s %s\n" "$name" "$host" "RST (WHITELIST)" "-"
  elif [ "$rc" -eq 6 ]; then
    printf "%-20s %-24s %-16s %s\n" "$name" "$host" "DNS_FAIL" "-"
  else
    printf "%-20s %-24s %-16s %s\n" "$name" "$host" "TIMEOUT/BLOCKED" "-"
  fi
done

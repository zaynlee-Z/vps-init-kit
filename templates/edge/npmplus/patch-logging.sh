#!/bin/sh
# alog is shared by the HTTP parent and explicitly configured fallback logs.
set -eu
conf=${1:-/usr/local/nginx/conf/nginx.conf}
launch=${2:-/usr/local/bin/launch.sh}
test "$(grep -cE '^[[:space:]]*log_format alog ' "$conf")" -eq 1
test "$(grep -cF 'access_log off; # http' "$conf")" -eq 1
awk '
  /^[[:space:]]*log_format alog / {
    print "  include /etc/vpskit-edge/http-base.conf;"
    print "  log_format alog \047[$time_iso8601] peer=$vpskit_peer site=$vpskit_site method=$vpskit_method reason=$vpskit_reason status=$status\047;"
    next
  }
  { print }
' "$conf" > "$conf.vpskit"
cat "$conf.vpskit" > "$conf"
rm "$conf.vpskit"

# LOGROTATE also controls generated fallback logging. Keep the upstream
# file-output switch and remove only the verified built-in rotation loop.
test "$(grep -c 'while true; do logrotate .* /etc/logrotate; sleep 25h;' "$launch")" -eq 1
sed -i '/while true; do logrotate .* \/etc\/logrotate; sleep 25h;/d' "$launch"

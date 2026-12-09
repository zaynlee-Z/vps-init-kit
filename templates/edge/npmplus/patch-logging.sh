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
    print "  log_format alog \047[$time_iso8601] peer=$vpskit_peer site=$vpskit_site service=$vpskit_service method=$vpskit_method reason=$vpskit_reason status=$status\047;"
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

# Clean stale Unix domain sockets before each foreground nginx / backend restart
# so an unclean container stop or crash cannot cause a permanent EADDRINUSE loop.
test "$(grep -c '^while true; do nginx -e stderr; done &$' "$launch")" -eq 1
test "$(grep -c '^while true; do index\.js; done$' "$launch")" -eq 1
awk '
  $0 == "while true; do nginx -e stderr; done &" {
    print "while true; do rm -f /run/nginx.sock /run/vpskit-edge-active.sock /tmp/vpskit-edge-active.sock; nginx -e stderr; done &"
    next
  }
  $0 == "while true; do index.js; done" {
    print "while true; do rm -f /run/npmplus.sock; index.js; done"
    next
  }
  { print }
' "$launch" > "$launch.vpskit"
cat "$launch.vpskit" > "$launch"
rm "$launch.vpskit"

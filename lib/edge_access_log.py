"""Shared, allowlisted NPMplus access log grammar."""

import re

SERVICE_SLUG = r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?"
LEGACY_FORMAT = (
    "[$time_iso8601] peer=$vpskit_peer site=$vpskit_site "
    "method=$vpskit_method reason=$vpskit_reason status=$status"
)
SERVICE_FORMAT = LEGACY_FORMAT.replace(" method=", " service=$vpskit_service method=")
NPM_ACCESS_LOG = re.compile(
    r"^\[(?P<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))\] "
    r"peer=(?P<ip>[0-9a-fA-F:.]+) site=(?P<site>api|sub|status|admin|fallback|other) "
    rf"(?:service=(?P<service>{SERVICE_SLUG}) )?"
    r"method=(?P<method>GET|HEAD|POST|OPTIONS|OTHER) "
    r"reason=(?P<reason>none|guard|auth) status=(?P<status>\d{3})$"
)

# Pre-C2 alog, the standard combined format and NPMplus proxy-host logs.
# The request is used only as a field boundary and is never captured.
_DATE = r"(?P<time>[^\]\r\n]+)"
_PEER = r"(?P<ip>\[?(?=[\da-fA-F:.]*[.:])[\da-fA-F:.]+\]?)"
_REQUEST = r'"(?:[^"\\]|\\.)*"'
RAW_ACCESS_LOGS = (
    re.compile(rf"^\[{_DATE}\]\s+\S+\s+{_PEER}\s+[\d.]+(?:\s+{_REQUEST}\s+(?P<status>\d{{3}})(?=\s|$))?(?=\s|$)"),
    re.compile(rf"^{_PEER}\s+\S+\s+\S+\s+\[{_DATE}\](?:\s+{_REQUEST}\s+(?P<status>\d{{3}})(?=\s|$))?"),
    re.compile(rf"^\[{_DATE}\]\s+-\s+\S+\s+(?P<status>\S+)\s+-\s+\S+\s+\S+\s+\S+\s+"
               rf"{_REQUEST}\s+\[Client {_PEER}\]"),
)


def access_service(match):
    return match['service'] or ('fallback' if match['site'] == 'fallback' else 'unknown')

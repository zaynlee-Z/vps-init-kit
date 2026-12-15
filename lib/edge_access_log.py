"""Shared, allowlisted NPMplus access log grammar."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
import re
import stat

from py_compat import parse_iso_utc

NPM_LOG_DIR = "srv/logs/npmplus"
SERVICE_SLUG = r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?"
LEGACY_FORMAT = (
    "[$time_iso8601] peer=$vpskit_peer site=$vpskit_site "
    "method=$vpskit_method reason=$vpskit_reason status=$status"
)
SERVICE_FORMAT = LEGACY_FORMAT.replace(" method=", " service=$vpskit_service method=")
NPM_ACCESS_LOG = re.compile(
    r"^\[(?P<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))\] "
    r"peer=(?P<ip>[0-9a-fA-F:.]+) site=(?P<site>api|sub|status|admin|fallback|other) "
    rf"(?:(?:svc|service)=(?P<service>{SERVICE_SLUG}) )?"
    r"method=(?P<method>GET|HEAD|POST|OPTIONS|OTHER) "
    r"reason=(?P<reason>none|guard|auth) status=(?P<status>\d{3})$"
)

# Pre-C2 alog, the standard combined format and NPMplus proxy-host logs.
# Capture only the method. The rest of the quoted request is a field boundary.
_DATE = r"(?P<time>[^\]\r\n]+)"
_PEER = r"(?P<ip>\[?(?=[\da-fA-F:.]*[.:])[\da-fA-F:.]+\]?)"
_QUOTED = r'"(?:[^"\\]|\\.)*"'
_REQUEST = r'"(?:(?P<method>[A-Z]+) )?(?:[^"\\]|\\.)*"'
RAW_ACCESS_LOGS = (
    re.compile(rf"^\[{_DATE}\][ \t]+\S+[ \t]+{_PEER}[ \t]+[\d.]+(?=\s|$)"
               rf"(?:[ \t]+{_REQUEST}[ \t]+(?P<status>\d{{3}}|-)(?=\s|$))?"),
    re.compile(rf"^{_PEER}[ \t]+\S+[ \t]+\S+[ \t]+\[{_DATE}\]"
               rf"(?:[ \t]+{_REQUEST}[ \t]+(?P<status>\d{{3}}|-)(?=\s|$))?"),
    re.compile(rf"^\[{_DATE}\]\s+-\s+(?:-|[0-9,: \t]+?)\s+(?P<status>\d{{3}}|-)\s+-\s+(?P<method>\S+)\s+\S+\s+\S+\s+"
               rf"{_QUOTED}\s+\[Client {_PEER}\]"),
)
HTTP_METHODS = frozenset(("GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE"))
LOG_NAME = re.compile(r"(?P<base>[^/]*(?P<type>access|error)\.log)(?:\.[0-9]+(?:\.gz)?)?")
LOG_PREFIX = re.compile(r"[^/]*(?P<type>access|error)\.log(?:\.|-)")
MANAGED_NPM_LOG = re.compile(r"(?:fallback_)?(?:access|error)\.log(?:\.[0-9]+(?:\.gz)?)?")


def safe_npm_files(names):
    return sorted({name for name in names if isinstance(name, str) and len(name) <= 255
                   and MANAGED_NPM_LOG.fullmatch(name)})[:32]


@dataclass(frozen=True, slots=True)
class AccessEvent:
    time: datetime | None
    ip: str
    method: str
    status: int | None
    site: str = "other"
    service: str = "unknown"
    reason: str = "none"
    redacted_format: bool = False


def access_log_time(value):
    try:
        when = (datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z") if "/" in value
                else parse_iso_utc(value))
        return when if when.tzinfo is not None else None
    except ValueError:
        return None


def parse_access_log(line):
    line = line.rstrip("\r\n")
    fields = NPM_ACCESS_LOG.fullmatch(line)
    redacted = fields is not None
    if not redacted:
        fields = next((match for pattern in RAW_ACCESS_LOGS if (match := pattern.match(line))), None)
    if fields is None:
        return None
    try:
        peer = str(ip_address(fields["ip"].strip("[]")))
    except ValueError:
        return None
    when = access_log_time(fields["time"])
    code = fields["status"]
    status = int(code) if code and re.fullmatch(r"[1-5][0-9]{2}", code) else None
    if redacted and code == "000":
        status = 0
    method = fields["method"] if fields["method"] in HTTP_METHODS else "OTHER"
    if redacted:
        site = fields["site"]
        service = fields["service"] or ("fallback" if site == "fallback" else "unknown")
        return AccessEvent(when, peer, method, status, site, service, fields["reason"], True)
    return AccessEvent(when, peer, method, status)


def discover_npm_logs(directory):
    """Return stream paths (including rotation-only streams) and safe gap counts."""
    sources = {}
    gaps = {}
    primary_available = False
    try:
        for path in sorted(directory.iterdir()):
            if match := LOG_NAME.fullmatch(path.name):
                try:
                    regular = stat.S_ISREG(path.lstat().st_mode)
                except FileNotFoundError:
                    continue  # Rotated during discovery.
                base = match["base"]
                source = ("npm-error" if match["type"] == "error" else
                          "npm-fallback" if base == "fallback_access.log" else "npm")
                sources[directory / base] = source
                if regular:
                    if path.name == "access.log":
                        primary_available = True
                    continue
            elif not (match := LOG_PREFIX.match(path.name)):
                continue
            key = f"uncovered_npm_{match['type']}_files"
            gaps[key] = gaps.get(key, 0) + 1
    except FileNotFoundError:
        pass
    except OSError:
        gaps["unreadable_npm_directory"] = 1
    if not primary_available:
        gaps["missing_npm_access_log"] = 1
    return sources, gaps


def log_rotations(path):
    pattern = re.compile(re.escape(path.name) + r"\.([0-9]+)(?:\.gz)?$")
    rotations = {}
    try:
        for item in path.parent.iterdir():
            if match := pattern.fullmatch(item.name):
                slot = int(match[1])
                # Prefer the uncompressed file when logrotate is still compressing.
                if slot not in rotations or item.suffix != ".gz":
                    rotations[slot] = item
    except FileNotFoundError:
        pass
    return [rotations[slot] for slot in sorted(rotations, reverse=True)]

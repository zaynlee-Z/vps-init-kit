#!/usr/bin/env bash
# Standalone S-UI/REALITY profile. Shared configuration is data, never shell code.
_proxy_rt() {
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/proxy_runtime.py" "$@"
}

_proxy_normalize_swap_choice() {
    case "${1:-}" in
        512|512m|512M) printf '512\n' ;;
        1|1g|1G|1024) printf '1024\n' ;;
        2|2g|2G|2048) printf '2048\n' ;;
        4|4g|4G|4096) printf '4096\n' ;;
        *) log_err "Swap 仅支持 512、1024、2048 或 4096 MB。"; return 1 ;;
    esac
}

_proxy_host_ram_mb() {
    if [[ "${VPSKIT_PROXY_RAM_MB:-}" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$VPSKIT_PROXY_RAM_MB"
        return 0
    fi
    awk '/^MemTotal:[[:space:]]+[0-9]+[[:space:]]+kB/ {print int($2 / 1024); exit}' /proc/meminfo
}

proxy_is_configured() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    [[ -f "${root%/}/etc/vpskit/proxy/instance.json" || "${VPSKIT_HOST_PROFILE:-}" == proxy ]]
}

_proxy_parse() {
    local root="${VPSKIT_HOST_ROOT:-/}" config="${CLI_PROXY_CONFIG:-}" caller flag var
    local state="${root%/}/etc/vpskit/proxy"
    local -a args=(--root "$root")
    if [[ -f "$state/instance.json" ]]; then
        args+=(--plan "$state/instance.json")
    fi
    if [[ -z "$config" && -f "$state/config.conf" &&
          ( "${1:-}" == sync || ! -f "$state/instance.json" ) ]]; then
        config="$state/config.conf"
    fi
    [[ -z "$config" ]] || args+=(--config "$config")
    caller="$(firewall_detect_caller_ip)" || return 1
    [[ -z "$caller" ]] || args+=(--caller-ip "$caller")
    while read -r flag var; do
        [[ -z "${!var:-}" ]] || args+=("--$flag" "${!var}")
    done <<'OPTIONS'
secrets-file CLI_PROXY_SECRETS
firewall-mode CLI_PROXY_FIREWALL_MODE
ssh-allowlist CLI_SSH_ALLOWLIST
sui-allowlist CLI_SUI_ALLOWLIST
reality-allowlist CLI_REALITY_ALLOWLIST
komari-endpoint CLI_KOMARI_ENDPOINT
sni CLI_REALITY_SNI
ssh-user CLI_SSH_USER
pubkey CLI_PUBKEY
pubkey-github CLI_PUBKEY_GITHUB
sui-image CLI_SUI_IMAGE
sui-sha256 CLI_SUI_SHA256
runtime CLI_PROXY_RUNTIME
swap-mb CLI_SWAP_MB
node-remark CLI_NODE_REMARK
OPTIONS
    _proxy_rt parse-config "${args[@]}"
}

_proxy_parse_for_sync() {
    _proxy_parse sync
}

# Read only the selected field into the shell. Never export the instance or
# delivery document (both contain credentials) to the environment.
_proxy_field() {
    "${VPSKIT_PYTHON:-python3}" -c '
import json, sys
data = json.load(sys.stdin)
value = data.get(sys.argv[1], "docker" if sys.argv[1] == "runtime" else None)
if value is None:
    raise KeyError(sys.argv[1])
if isinstance(value, list):
    print(",".join(map(str, value)))
elif isinstance(value, bool):
    print(str(value).lower())
else:
    print(value)
' "$1" < "$2"
}

_proxy_runtime_type() {
    local root="${VPSKIT_HOST_ROOT:-/}" path="${1:-}"
    path="${path:-${root%/}/etc/vpskit/proxy/instance.json}"
    if [[ ! -f "$path" ]]; then
        printf '%s\n' docker
        return 0
    fi
    _proxy_field runtime "$path" 2>/dev/null || printf '%s\n' docker
}

_proxy_firewall_mode() {
    local root="${VPSKIT_HOST_ROOT:-/}" path="${1:-}"
    path="${path:-${root%/}/etc/vpskit/proxy/instance.json}"
    if [[ ! -f "$path" ]]; then
        printf '%s\n' host-ufw
        return 0
    fi
    "${VPSKIT_PYTHON:-python3}" -c '
import json, sys
p = json.load(sys.stdin)
print(p.get("config", p).get("firewall_mode", "host-ufw"))
' < "$path"
}

# Keep only current service ports, or remove service grants on uninstall.
# Match exact comments and leave every SSH grant untouched.
_proxy_prune_guard_ufw_rules() {
    local panel_port="${1:-}" reality_port="${2:-}" status numbers
    status="$(LC_ALL=C ufw status numbered)" || return 1
    numbers="$(awk -v panel="$panel_port" -v reality="$reality_port" '
        /^\[[ 0-9]+\]/ {
            i=index($0, "#"); if (!i) next
            tag=substr($0,i+1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", tag)
            if (tag != "VPSKit Proxy Guard S-UI Panel" && tag != "VPSKit Proxy Guard REALITY") next
            wanted=(tag == "VPSKit Proxy Guard S-UI Panel" ? panel : reality)
            rule=$0; sub(/^\[[ 0-9]+\][[:space:]]*/, "", rule)
            split(rule, fields, /[[:space:]]+/)
            if (wanted != "" && (fields[1] == wanted || fields[1] == wanted "/tcp")) next
            n=$0; sub(/^\[ */, "", n); sub(/\].*/, "", n); ids[++count]=n+0
        }
        END {for (i=count;i>0;i--) print ids[i]}
    ' <<< "$status")" || return 1
    _firewall_ufw_delete_numbers <<< "$numbers"
}

_proxy_configure_guard_ufw() {
    local fw_mode="$1" panel_port="$2" reality_port="$3" ssh_port status
    if [[ "$fw_mode" == cloud-sg ]]; then
        log_info "cloud-sg Guard 使用独立 nftables 表，保持现有 UFW 不变。"
        return 0
        if [[ -z "${CURRENT_SSH_PORTS[*]:-}" ]]; then detect_ssh_state || return 1; fi
        _firewall_proxy_ipv6 || return 1
        for ssh_port in "${CURRENT_SSH_PORTS[@]:-${CURRENT_SSH_PORT:-22}}"; do
            ufw allow "${ssh_port}/tcp" comment 'VPSKit Proxy Guard SSH' >/dev/null || return 1
        done
        ufw allow "${panel_port}/tcp" comment 'VPSKit Proxy Guard S-UI Panel' >/dev/null || return 1
        ufw route allow proto tcp from any to any port "$panel_port" comment 'VPSKit Proxy Guard S-UI Panel' >/dev/null || return 1
        ufw allow "${reality_port}/tcp" comment 'VPSKit Proxy Guard REALITY' >/dev/null || return 1
        ufw route allow proto tcp from any to any port "$reality_port" comment 'VPSKit Proxy Guard REALITY' >/dev/null || return 1
        ufw default deny incoming >/dev/null && ufw default allow outgoing >/dev/null || return 1
        _inject_ufw_docker_rules && _inject_ufw_docker_ipv6_rules || return 1
        ufw logging low >/dev/null || return 1
        ufw --force enable >/dev/null || return 1
        _proxy_prune_guard_ufw_rules "$panel_port" "$reality_port" || return 1
        ufw reload >/dev/null || return 1
    else
        status="$(LC_ALL=C ufw status verbose)" || return 1
        if ! grep -q '^Status: active$' <<< "$status"; then
            log_err "host-ufw 模式需要已启用的 UFW，请先运行 --proxy sync-firewall。"
            return 1
        fi
        if ! grep -qE '^Logging: on([[:space:]]|$)' <<< "$status"; then
            ufw logging low >/dev/null || return 1
        fi
    fi
}

_proxy_enable_guard() {
    local root="${VPSKIT_HOST_ROOT:-/}" fw_mode panel_port reality_port
    local state="${root%/}/etc/vpskit/proxy"
    local previous_plan="${plan:-}" guard_plan=""
    require_root || return 1
    [[ "${OS_TIER:-}" == 1 ]] || { log_err "独立 Host-Guard 代理模式需要 Tier 1 主机。"; return 1; }
    [[ "$(host_profile)" == proxy ]] || { log_err "仅支持在 proxy 主机启用独立 Host-Guard。"; return 1; }
    [[ -f "$state/instance.json" ]] || { log_err "缺少代理实例。"; return 1; }
    if [[ "$(_proxy_field runtime "$state/instance.json" 2>/dev/null || true)" == docker ]]; then
        guard_plan="$(mktemp)" || return 1
        plan="$guard_plan"
        _proxy_parse > "$guard_plan" || { rm -f -- "$guard_plan"; plan="$previous_plan"; return 1; }
        _proxy_ensure_journald || { rm -f -- "$guard_plan"; plan="$previous_plan"; return 1; }
        rm -f -- "$guard_plan"
        plan="$previous_plan"
    fi
    fw_mode="$(_proxy_firewall_mode "$state/instance.json")" || return 1
    panel_port="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
    reality_port="$(_proxy_field reality_port "$state/instance.json")" || return 1
    if [[ "$root" == / ]]; then
        if [[ "$fw_mode" != cloud-sg ]]; then
            command -v ufw >/dev/null || pkg_install ufw || return 1
        fi
        command -v nft >/dev/null || pkg_install nftables || return 1
        [[ -x /usr/local/bin/vpskit ]] || install_global_cli || return 1
        _proxy_configure_guard_ufw "$fw_mode" "$panel_port" "$reality_port" || return 1
        if [[ "$fw_mode" == cloud-sg ]]; then
            # Cloud-SG mode manages Fail2ban exclusively through Host-Guard's
            # nftables action; never install unmanaged ufw/nftables-multiport jails.
            if ! command -v fail2ban-client >/dev/null || ! "${VPSKIT_PYTHON:-python3}" -c 'import systemd.journal' >/dev/null 2>&1; then
                pkg_install fail2ban python3-systemd || return 1
            fi
            if [[ ! -e "${root%/}/var/log/fail2ban.log" && ! -L "${root%/}/var/log/fail2ban.log" ]]; then
                install -d -m 0755 -- "${root%/}/var/log" || return 1
                install -m 0640 /dev/null "${root%/}/var/log/fail2ban.log" || return 1
            fi
        elif [[ ! -f "${root%/}/var/lib/vpskit/guard/state/enabled" ]] || ! systemctl is-active --quiet fail2ban 2>/dev/null; then
            if [[ -z "${CURRENT_SSH_PORTS[*]:-}" ]]; then detect_ssh_state || return 1; fi
            firewall_setup_fail2ban "${CURRENT_SSH_PORTS[0]:-${CURRENT_SSH_PORT:-22}}" || return 1
        fi
    fi
    # First deployment already publishes the manifest with its bootstrap snapshot.
    if [[ "${1:-}" != --manifest-written ]]; then
        _host_manifest write proxy --with-guard --root "$root" --os-tier "$OS_TIER" >/dev/null || return 1
    fi
    vpskit_load_capabilities || return 1
    if [[ "$root" == / ]]; then
        edge_cli --edge-init || return 1
        edge_cli --edge-audit || return 1
    fi
    log_ok "独立 Host-Guard 已启用，无 Web 面板 / NPMplus / Shield；主菜单 [1]/[2]/[4] 已解锁。"
    log_info "可使用 --bans / --unban / --wl / --bl / --edge-audit / --edge-rollback 管理防护。"
}

# Read the restored declaration, rather than capabilities cached before restore.
_proxy_restore_guard_ufw() {
    local root="${VPSKIT_HOST_ROOT:-/}" enabled panel_port reality_port
    local state="${root%/}/etc/vpskit/proxy" host="${root%/}/etc/vpskit/host.json"
    [[ -f "$host" ]] || return 0
    enabled="$("${VPSKIT_PYTHON:-python3}" -c '
import json, sys
print(str(json.load(sys.stdin)["capabilities"]["host_guard"]).lower())
' < "$host")" || return 1
    [[ "$enabled" == true ]] || return 0
    panel_port="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
    reality_port="$(_proxy_field reality_port "$state/instance.json")" || return 1
    _proxy_configure_guard_ufw cloud-sg "$panel_port" "$reality_port"
}

_proxy_preview() {
    local caller="${1:-}" mode="${2:-deploy}" want_guard="${3:-false}"
    "${VPSKIT_PYTHON:-python3}" -c '
import json, sys
p = json.load(sys.stdin)
runtime = p.get("runtime", "docker")
runtime_step = "本机 S-UI native" if runtime == "native" else "03-docker"
sui_line = "本机 s-ui.service (native)" if runtime == "native" else p["sui_image"]
want_guard = len(sys.argv) > 3 and sys.argv[3].lower() == "true"
guard_line = "  独立 Host-Guard（含 Fail2ban）：启用" if want_guard else "  独立 Host-Guard（含 Fail2ban）：跳过（最低配模式）"
excluded = "NPMplus、Shield、CPA、CrowdSec" if want_guard else "NPMplus、Shield、CPA、Fail2ban、CrowdSec"
if p.get("firewall_mode") == "cloud-sg":
    print("代理部署计划（cloud-sg 云安全组一步到底模式）")
    print("  01-clean → 02-base（Swap %s MB，保留现有 Swap）→ %s" % (p["swap_mb"], runtime_step))
    print("  跳过 04-security（不改动本机 SSH）与 05-firewall（不启用本机 UFW / DOCKER-USER）")
    print("  S-UI", sui_line, "；可选 Komari Zig Agent", p["komari_endpoint"] or "未配置")
    print(guard_line)
    print("  排除组件：" + excluded)
    print("  云安全组：请直接在云厂商控制台控制 TCP 22、交付报告中的 S-UI 面板端口与 REALITY 端口；Komari 仅需出站。")
    sys.exit(0)
if sys.argv[2] == "sync":
    print("代理防火墙同步计划（IPv4/IPv6 UFW 与 DOCKER-USER）")
else:
    print("代理部署计划")
    print("  01-clean → 02-base（Swap %s MB，保留现有 Swap）→ %s" % (p["swap_mb"], runtime_step))
    print("  04-security（22/tcp，仅密钥）→ 05-firewall（IPv4/IPv6 UFW 与 DOCKER-USER）")
    print("  S-UI", sui_line, "；可选 Komari Zig Agent", p["komari_endpoint"] or "未配置")
    print(guard_line)
    print("  排除组件：" + excluded)
for label, key in (("SSH", "ssh_allowlist"), ("S-UI", "sui_admin_allowlist"), ("REALITY", "reality_allowlist")):
    print(" ", label, "允许来源", ", ".join(p[key]) or "无公网来源")
if sys.argv[1]:
    print("  当前 SSH 来源", sys.argv[1], "已覆盖" if p["caller_covered"] else "未覆盖！收紧后将失去访问权限")
print("  caller_covered:", str(p["caller_covered"]).lower(), "" if sys.argv[1] else "（当前 SSH 来源未知）")
print("  云安全组：保留救援会话，先放行可信来源到 22/tcp，再同步双栈 UFW；")
print("  按交付报告放行面板和 REALITY 端口，外部实测通过后再移除旧规则。")
' "$caller" "$mode" "$want_guard"
}

proxy_profile_plan() (
    set -o pipefail
    local caller want_guard=false
    caller="$(firewall_detect_caller_ip)" || return 1
    if [[ "${CLI_PROXY_WITH_GUARD:-false}" == true ]] || { declare -F cap_enabled >/dev/null && cap_enabled host_guard; }; then
        want_guard=true
    fi
    _proxy_parse | _proxy_preview "$caller" deploy "$want_guard"
)

_proxy_compose() (
    local root="${VPSKIT_HOST_ROOT:-/}"
    cd -- "${root%/}/srv/proxy/s-ui" || return 1
    docker compose --env-file .env -f compose.yaml "$@"
)

_proxy_wait_sui() {
    local deadline=$((SECONDS + 20))
    until docker exec s-ui ./sui healthcheck >/dev/null 2>&1; do
        (( SECONDS < deadline )) || { log_err "S-UI 健康检查超时。"; return 1; }
        sleep 1
    done
}

_proxy_ensure_journald() {
    [[ "$(_proxy_field runtime "$plan")" == docker ]] || return 0
    local type
    type="$(docker inspect --format '{{.HostConfig.LogConfig.Type}}' s-ui 2>/dev/null || true)"
    if [[ -n "$type" && "$type" != journald ]]; then
        _proxy_rt render-compose --root "$root" --plan "$plan" >/dev/null || return 1
        _proxy_compose up -d --force-recreate || return 1
    fi
}

# Serialize shell-level lifecycle operations too (the Python lock only covers
# individual runtime commands). FD closes on exit from the calling subshell.
_proxy_lock() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    local dir="${root%/}/run/vpskit-proxy"
    install -d -m 0700 -- "$dir" || return 1
    exec {proxy_lock_fd}<"$dir" || return 1
    flock -n "$proxy_lock_fd" || { log_err "已有代理部署或维护任务正在执行。"; return 1; }
}

_proxy_mark() {
    _proxy_rt ensure-instance --root "$root" --plan "$plan" --mark-step "$1" > "$work/progress"
}

_proxy_done() {
    local steps
    steps="$(_proxy_field steps_completed "$work/progress")" && [[ ",$steps," == *",$1,"* ]]
}

_proxy_firewall() {
    _proxy_rt firewall-plan --root "$root" --plan "$plan" > "$work/rules" &&
        firewall_reconcile_proxy_rules "$work/rules"
}

_proxy_verify() (
    local format="$1" root="${VPSKIT_HOST_ROOT:-/}" status
    shift
    status="$(mktemp)" || return 1
    trap 'rm -f -- "$status"' EXIT
    komari_status_kv > "$status" || return 1
    PUBLIC_IPV4="${PUBLIC_IPV4:-}" PUBLIC_IPV6="${PUBLIC_IPV6:-}" _proxy_rt verify-host --root "$root" --komari-kv "$status" --format "$format" "$@"
)

proxy_verify_and_report() {
    local -a flags=()
    [[ "${CLI_PROXY_SHOW_SECRETS:-false}" != true ]] || flags+=(--show-secrets)
    [[ "${CLI_PROXY_SKIP_SNI_CHECK:-false}" != true ]] || flags+=(--skip-sni-check)
    _proxy_verify text "${flags[@]}"
}

_proxy_backup() (
    local root="${VPSKIT_HOST_ROOT:-/}" archive_json path runtime
    local -a args=(backup-archive --root "$root")
    [[ -z "${1:-}" ]] || args+=(--output "$1")
    runtime="$(_proxy_runtime_type)"
    if [[ "$runtime" != native ]]; then
        # Arm before stop so a signal or a failed archive also restarts the service.
        trap 'rc=$?; _proxy_compose up -d >&2 || rc=1; exit "$rc"' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM HUP
        _proxy_compose stop s-ui >&2 || return 1
    fi
    archive_json="$(_proxy_rt "${args[@]}")" || return 1
    path="$("${VPSKIT_PYTHON:-python3}" -c 'import json,sys; print(json.load(sys.stdin)["archive"])' <<< "$archive_json")" || return 1
    [[ "$(stat -c %a -- "$path")" == 600 ]] || return 1
    printf '%s\n' "$path"
)

_proxy_komari() {
    local -
    { set +x; } 2>/dev/null
    local CLI_KOMARI_ENDPOINT CLI_KOMARI_DISABLE_WEB_SSH CLI_KOMARI_IGNORE_CERT
    local CLI_KOMARI_TOKEN="${CLI_KOMARI_TOKEN:-}"
    CLI_KOMARI_ENDPOINT="$(_proxy_field komari_endpoint "$plan")" || return 1
    if [[ -z "$CLI_KOMARI_ENDPOINT" ]]; then
        rm -f -- "$state/komari-pending-token"
        return
    fi
    if [[ -z "$CLI_KOMARI_TOKEN" && -n "${CLI_PROXY_SECRETS:-}" ]]; then
        CLI_KOMARI_TOKEN="$(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$VPSKIT_ROOT/lib" "${VPSKIT_PYTHON:-python3}" -c '
from proxy_runtime import _assignments
import sys
v = _assignments(sys.argv[1], private=True)
print(v.get("KOMARI_TOKEN") or v["PROXY_KOMARI_TOKEN"])
' "$CLI_PROXY_SECRETS")" || return 1
    fi
    komari_detect_status || return 1
    if [[ -z "$CLI_KOMARI_TOKEN" && "$KOMARI_INSTALL_STATE" == not-installed && "${NON_INTERACTIVE:-false}" != true ]]; then
        printf 'Komari 节点 Token（输入隐藏，回车稍后接入）: ' >/dev/tty
        IFS= read -rs CLI_KOMARI_TOKEN </dev/tty || return 1
        printf '\n' >/dev/tty
    fi
    if [[ -n "$CLI_KOMARI_TOKEN" ]]; then
        CLI_KOMARI_DISABLE_WEB_SSH="$(_proxy_field komari_disable_web_ssh "$plan")" || return 1
        CLI_KOMARI_IGNORE_CERT="$(_proxy_field komari_ignore_cert "$plan")" || return 1
        NON_INTERACTIVE=true komari_install_zig_agent || return 1
        rm -f -- "$state/komari-pending-token"
    elif [[ "$KOMARI_INSTALL_STATE" == not-installed ]]; then
        : > "$state/komari-pending-token" || return 1
        log_warn "已设置 Komari 主控，缺少本机 Token。请稍后在探针菜单接入。"
    else
        rm -f -- "$state/komari-pending-token" || return 1
        _komari_print_status
    fi
}

_proxy_deploy_sui() {
    local server="${PUBLIC_IPV4:-${PUBLIC_IPV6:-}}"
    local -a args=(provision-sui --root "$root" --plan "$plan")
    [[ -z "$server" ]] || args+=(--public-host "$server")
    if [[ "$(_proxy_field runtime "$plan")" == native ]]; then
        PYTHONPATH="$VPSKIT_ROOT/lib" "${VPSKIT_PYTHON:-python3}" - "$root" "$(_proxy_field sui_sha256 "$plan")" <<'PY'
from pathlib import Path
import sys
from proxy_backend import NativeBackend
root = Path(sys.argv[1])
sha = sys.argv[2] or None
backend = NativeBackend(root)
backend.download_and_extract(sha256=sha, target=root / "usr/local/s-ui")
unit = root / "etc/systemd/system/s-ui.service"
unit.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
unit.write_text(backend.service_unit("/usr/local/s-ui"))
unit.chmod(0o644)
PY
        if [[ "$root" == / ]]; then systemctl daemon-reload && systemctl enable --now s-ui.service || return 1; fi
        _proxy_rt "${args[@]}" >/dev/null
        return
    fi
    _proxy_rt render-compose --root "$root" --plan "$plan" >/dev/null || return 1
    if [[ ! -e "${root%/}/srv/data/s-ui/db/s-ui.db" ]]; then
        # Pull outside the short runtime probe timeout. Initialization publishes
        # the configured SQLite DB before starting the port-mapped container.
        _proxy_compose pull || return 1
        args+=(--configure-panel)
    else
        _proxy_compose up -d && _proxy_wait_sui || return 1
    fi
    _proxy_rt "${args[@]}" >/dev/null
}

_proxy_ssh_signature() {
    "${VPSKIT_PYTHON:-python3}" - "$plan" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

plan = json.loads(Path(sys.argv[1]).read_text())
policy = [plan[k] for k in ("ssh_allowlist", "ssh_user", "ssh_pubkeys", "ssh_pubkey_github")]
if plan["ssh_pubkey_file"]:
    policy.append(Path(plan["ssh_pubkey_file"]).read_text())
print(hashlib.sha256(json.dumps(policy).encode()).hexdigest())
PY
}

_proxy_ssh_rules_current() {
    local current
    current="$(LC_ALL=C ufw status verbose)" || return 1
    _proxy_rt check-ufw --root "$root" --plan "$plan" --tag "VPSKit Proxy SSH" <<< "$current"
}

_proxy_check_existing_panel() {
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$VPSKIT_ROOT/lib" "${VPSKIT_PYTHON:-python3}" - "$plan" "$root" <<'PYTHON'
import json
import sys
from pathlib import Path
from proxy_runtime import _load

plan = json.loads(Path(sys.argv[1]).read_text())
state = _load(Path(sys.argv[2]), missing=True)
if "inbound_id" in state:
    old_mode = state["config"].get("firewall_mode", "host-ufw")
    new_mode = plan.get("firewall_mode", "host-ufw")
    if old_mode != new_mode:
        sys.exit(f"已有代理实例使用 {old_mode} 模式，不能直接切换为 {new_mode} 模式；如需变更请先卸载或重建实例。")
    for key in ("sui_admin_user", "sui_panel_path", "sui_client_name", "reality_sni", "reality_fingerprint"):
        if state["config"][key] != plan[key]:
            sys.exit(f"已有 S-UI 数据库，不能在重复部署中更改 {key}。")
    if state["config"]["sui_image"] != plan["sui_image"]:
        sys.exit("已有 S-UI 实例，请使用 --proxy upgrade 更新固定镜像。")
PYTHON
}

_proxy_security() {
    local CLI_SSH_PORT=22 DEFAULT_SSH_PORT=22 ENABLE_UFW=true ENABLE_FAIL2BAN=false ENABLE_UFW_DOCKER_PROTECTION=true
    local VPSKIT_SSH_ALLOWLIST="$ssh_sources" CLI_SSH_USER CLI_PUBKEY CLI_PUBKEY_GITHUB keyfile
    CLI_SSH_USER="$(_proxy_field ssh_user "$plan")" || return 1
    CLI_PUBKEY="$(_proxy_field ssh_pubkeys "$plan")" || return 1
    CLI_PUBKEY_GITHUB="$(_proxy_field ssh_pubkey_github "$plan")" || return 1
    keyfile="$(_proxy_field ssh_pubkey_file "$plan")" || return 1
    if [[ -z "$CLI_PUBKEY" && -n "$keyfile" ]]; then CLI_PUBKEY="$(cat -- "$keyfile")" || return 1; fi
    run_module_security true
}

proxy_profile_apply() (
    set -o pipefail
    { set +x; } 2>/dev/null
    require_root || return 1
    [[ "${OS_TIER:-}" == 1 ]] || { log_err "代理模式需要 Tier 1 主机。"; return 1; }
    local root="${VPSKIT_HOST_ROOT:-/}" proxy_lock_fd work plan profile signature ssh_sources fw_mode option want_guard=false
    local state="${root%/}/etc/vpskit/proxy" CURRENT_BACKUP_DIR=""
    local -a finalize=()
    _proxy_lock || return 1
    if declare -F vpskit_load_capabilities >/dev/null; then vpskit_load_capabilities || return 1; fi
    profile="$(host_profile)" || return 1
    for option in "$@"; do
        [[ "$option" != --with-guard ]] || want_guard=true
    done
    if [[ "$profile" == proxy ]] && cap_enabled host_guard; then want_guard=true; fi
    case "$profile" in
        proxy|uninitialized) ;;
        legacy)
            # SSH creates the legacy marker before host.json publication. Only
            # resume the first-install transaction whose snapshot proves this.
            [[ -f "$state/instance.json" && -s "$state/bootstrap-snapshot" ]] &&
                PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$VPSKIT_ROOT/lib" "${VPSKIT_PYTHON:-python3}" -c '
from host_manifest import _new_ssh_marker
import sys
sys.exit(not _new_ssh_marker(sys.argv[1], sys.argv[2]))
' "$root" "$(<"$state/bootstrap-snapshot")" || { log_err "无法覆盖既有安装。"; return 1; } ;;
        *) log_err "当前主机模式 ${profile} 与代理部署不兼容。"; return 1 ;;
    esac
    umask 077
    work="$(mktemp -d)" || return 1
    trap 'rm -rf -- "$work"' EXIT
    plan="$work/plan"
    _proxy_parse > "$plan" || return 1
    if [[ "${NON_INTERACTIVE:-false}" != true && -z "${CLI_SWAP_MB:-}" &&
          -z "${CLI_PROXY_CONFIG:-}" && ! -f "$state/instance.json" ]]; then
        local swap_choice normalized_swap
        prompt_input "Swap 大小 [512] 512M / [1] 1G (1024 MB) / [2] 2G (2048 MB) / [4] 4G (4096 MB)" "1" swap_choice || return 1
        normalized_swap="$(_proxy_normalize_swap_choice "$swap_choice")" || return 1
        CLI_SWAP_MB="$normalized_swap"
        _proxy_parse > "$plan" || return 1
    fi
    if [[ "${NON_INTERACTIVE:-false}" != true && -z "${CLI_PROXY_FIREWALL_MODE:-}" &&
          -z "${CLI_PROXY_CONFIG:-}" && ! -f "$state/instance.json" ]]; then
        local mode_choice=""
        prompt_input "部署模式 [1] host-ufw（默认，本机双栈 UFW + SSH 白名单加固） / [2] cloud-sg（云安全组托管，跳过本机 SSH/UFW 一步到底）" "1" mode_choice || return 1
        case "$mode_choice" in
            2|cloud-sg)
                CLI_PROXY_FIREWALL_MODE="cloud-sg"
                _proxy_parse > "$plan" || return 1 ;;
            1|host-ufw) ;;
            *) log_err "部署模式仅接受 1 / host-ufw 或 2 / cloud-sg。"; return 1 ;;
        esac
    fi
    fw_mode="$(_proxy_firewall_mode "$plan")" || return 1
    if [[ "${NON_INTERACTIVE:-false}" != true ]]; then
        if [[ "$want_guard" != true && ! -f "$state/instance.json" ]]; then
            local ram_mb
            ram_mb="$(_proxy_host_ram_mb)"
            printf '检测到主机物理内存：%s MB\n' "${ram_mb:-未知}"
            if [[ "${ram_mb:-0}" =~ ^[0-9]+$ ]] && (( ram_mb < 768 )); then
                printf '%s\n' '低于 768 MB（如 512M 机型）建议保持最低配模式（不开启 Fail2ban / Host-Guard），避免内存吃紧；推荐配合 cloud-sg 云安全组。'
            else
                printf '%s\n' '>= 768 MB（如 1C1G 及以上）可按需开启独立 Host-Guard（含 nftables + Fail2ban 防爆破/防扫段，无 Web 面板，常驻额外占用约 30~60 MB）。'
            fi
            if prompt_confirm "是否同时开启独立 Host-Guard（含 Fail2ban，无 Web 面板）？" n; then
                want_guard=true
            fi
        fi
        local CLI_SSH_ALLOWLIST="${CLI_SSH_ALLOWLIST:-}" CLI_REALITY_ALLOWLIST="${CLI_REALITY_ALLOWLIST:-}"
        local CLI_KOMARI_ENDPOINT="${CLI_KOMARI_ENDPOINT:-}"
        if [[ "$fw_mode" == host-ufw ]]; then
            if [[ -z "$(_proxy_field ssh_allowlist "$plan")" ]]; then
                prompt_input "SSH 允许来源（IPv4/IPv6 CIDR，留空仅救援网段）" "" CLI_SSH_ALLOWLIST
            fi
            if [[ -z "$(_proxy_field reality_allowlist "$plan")" ]]; then
                prompt_input "REALITY 允许来源（CIDR、any 或留空关闭公网入口）" "" CLI_REALITY_ALLOWLIST
            fi
        fi
        if [[ -z "$(_proxy_field komari_endpoint "$plan")" && ! -f "$state/instance.json" ]]; then
            if [[ "$fw_mode" == cloud-sg ]]; then
                prompt_input "Komari 主控地址（可留空，不配置请直接回车）" "" CLI_KOMARI_ENDPOINT
            else
                prompt_input "Komari 主控地址（可留空）" "" CLI_KOMARI_ENDPOINT
            fi
        fi
        _proxy_parse > "$plan" || return 1
        _proxy_preview "$(firewall_detect_caller_ip)" deploy "$want_guard" < "$plan" || return 1
        prompt_confirm_yes "执行代理部署或恢复未完成步骤" || return 1
    fi
    if [[ "$fw_mode" != cloud-sg ]]; then
        ssh_sources="$(_proxy_field ssh_allowlist "$plan")" || return 1
        ssh_sources="${ssh_sources:-100.64.0.0/10,fd7a:115c:a1e0::/48}"
        if [[ "${NON_INTERACTIVE:-false}" == true ]]; then
            _ssh_allowlist_preflight "$ssh_sources" || return 1
        fi
    fi
    run_all_detections || return 1
    if [[ "$fw_mode" != cloud-sg ]]; then
        signature="$(_proxy_ssh_signature)" || return 1
        local needs_security=true
        if [[ -f "$state/ssh-policy.sha256" && "$(<"$state/ssh-policy.sha256")" == "$signature" &&
              "${CURRENT_SSH_PORTS[*]}" == 22 ]] &&
            _check_ssh_effective_policy 22 "$(_proxy_field ssh_user "$plan")" >/dev/null 2>&1 && _proxy_ssh_rules_current; then
            needs_security=false
        fi
        if [[ "${NON_INTERACTIVE:-false}" == true && "$needs_security" == true ]]; then
            [[ "${SKIP_SSH_CONFIRM:-false}" == true && "${CURRENT_SSH_PORTS[*]}" == 22 ]] ||
                { log_err "非交互 SSH 加固需要 --skip-ssh-confirm 且当前仅监听 22/tcp。"; return 1; }
            _require_root_password || return 1
        fi
    fi

    if [[ "${CLI_PROXY_SKIP_SNI_CHECK:-false}" != true ]]; then
        local sni fallbacks selected
        sni="$(_proxy_field reality_sni "$plan")" || return 1
        fallbacks="$(_proxy_field reality_sni_fallbacks "$plan")" || return 1
        _proxy_rt verify-sni --sni "$sni" --fallbacks "$fallbacks" > "$work/sni" || return 1
        selected="$(_proxy_field sni "$work/sni")" || return 1
        if [[ "$selected" != "$sni" ]]; then
            _proxy_rt parse-config --plan "$plan" --sni "$selected" > "$work/selected" &&
                mv -- "$work/selected" "$plan" || return 1
        fi
    fi
    _proxy_check_existing_panel || return 1
    # All read-only validation precedes the host backup and bootstrap modules.
    if [[ "$profile" != proxy && -f "$state/bootstrap-snapshot" ]]; then
        CURRENT_BACKUP_DIR="$(<"$state/bootstrap-snapshot")"
    fi
    backup_init_session proxy || return 1
    local existing_instance=false clean_base_done=false steps
    [[ ! -f "$state/instance.json" ]] || existing_instance=true
    if [[ "$existing_instance" == true ]]; then
        steps="$(_proxy_field steps_completed "$state/instance.json")" || return 1
        [[ ",$steps," != *,clean_base,* ]] || clean_base_done=true
    fi
    install -d -m 0700 "$state" || return 1
    if [[ "$profile" != proxy ]]; then
        printf '%s\n' "$CURRENT_BACKUP_DIR" > "$state/bootstrap-snapshot" || return 1
        finalize+=(--bootstrap-snapshot "$CURRENT_BACKUP_DIR")
    fi
    if [[ "$clean_base_done" != true ]]; then
        local swap_mb enable_bbr tz
        swap_mb="$(_proxy_field swap_mb "$plan")" || return 1
        enable_bbr="$(_proxy_field enable_bbr "$plan")" || return 1
        tz="$(_proxy_field timezone "$plan")" || return 1
        run_module_clean || return 1
        SWAP_SIZE_MB="$swap_mb" CLI_SWAP_MB="$swap_mb" ENABLE_BBR="$enable_bbr" CLI_TIMEZONE="$tz" run_module_base || return 1
    fi
    if declare -F ensure_swap_capacity >/dev/null; then
        ensure_swap_capacity "$(_proxy_field swap_mb "$plan")" || return 1
    fi
    # Port allocation calls ss, installed by 02-base on minimal images.
    _proxy_mark config_and_instance || return 1
    if [[ "$clean_base_done" != true ]]; then
        _proxy_mark clean_base || return 1
    fi
    if [[ "$(_proxy_field runtime "$plan")" == docker ]] && ! _proxy_done docker; then
        local mirror
        mirror="$(_proxy_field docker_mirror "$plan")" || return 1
        CLI_DOCKER_MIRROR="$mirror" run_module_docker || return 1
        _proxy_mark docker || return 1
    fi
    if [[ "$fw_mode" != cloud-sg ]]; then
        if ! _proxy_done ssh_and_firewall || [[ "$needs_security" == true ]]; then
            _proxy_security || return 1
        else
            _ssh_allowlist_preflight "$ssh_sources" || return 1
        fi
        _proxy_firewall && _proxy_mark ssh_and_firewall || return 1
        printf '%s\n' "$signature" > "$state/ssh-policy.sha256" || return 1
    fi
    _proxy_deploy_sui && _proxy_mark sui_deploy || return 1
    _proxy_komari || return 1
    if [[ ! -e "$state/komari-pending-token" ]]; then _proxy_mark komari || return 1; fi
    backup_register_target "${root%/}/etc/vpskit/host.json" || return 1
    if [[ "$want_guard" == true ]]; then
        _host_manifest write proxy --root "$root" --os-tier "$OS_TIER" --with-guard "${finalize[@]}" >/dev/null || return 1
        vpskit_load_capabilities || return 1
        _proxy_enable_guard --manifest-written || return 1
    else
        _host_manifest write proxy --root "$root" --os-tier "$OS_TIER" "${finalize[@]}" >/dev/null || return 1
    fi
    _proxy_mark host_manifest || return 1
    local -a initial_archives
    shopt -s nullglob
    initial_archives=("${root%/}"/var/backups/vps-init-kit/proxy/*.tar.gz)
    if (( ${#initial_archives[@]} == 0 )); then
        _proxy_backup || return 1
        _proxy_wait_sui || return 1
    fi
    _proxy_mark initial_backup || return 1
    proxy_verify_and_report && _proxy_mark verify_and_report
)

_proxy_init_config() (
    local root="${VPSKIT_HOST_ROOT:-/}" path="${1:-}" stage key value replace=false
    local -a fields=() values=()
    path="${path:-${root%/}/etc/vpskit/proxy/config.conf}"
    [[ ! -L "$path" ]] || { log_err "配置目标是符号链接。"; return 1; }
    if [[ -e "$path" ]]; then
        [[ -f "$path" ]] && prompt_confirm_yes "覆盖现有配置 $path" || return 1
        replace=true
    fi
    umask 077
    mkdir -p -- "$(dirname -- "$path")" || return 1
    stage="$(mktemp -d -- "$(dirname -- "$path")/.proxy-config.XXXXXXXX")" || return 1
    trap 'rm -rf -- "$stage"' EXIT
    cp -- "$VPSKIT_ROOT/templates/proxy/proxy.conf.example" "$stage/config" || return 1
    local config_mode="${CLI_PROXY_FIREWALL_MODE:-host-ufw}"
    local swap_choice normalized_swap
    if [[ -n "${CLI_PROXY_FIREWALL_MODE:-}" ]]; then
        fields+=(PROXY_FIREWALL_MODE); values+=("$config_mode")
    fi
    if [[ "${NON_INTERACTIVE:-false}" != true ]] && prompt_confirm "现在填写来源、公钥和监控地址？" n; then
        local label
        local -a questions
        prompt_input "防火墙与 SSH 模式（host-ufw 或 cloud-sg，留空默认 host-ufw）" "$config_mode" config_mode || return 1
        case "$config_mode" in
            host-ufw|cloud-sg) ;;
            *) log_err "防火墙与 SSH 模式仅接受 host-ufw 或 cloud-sg。"; return 1 ;;
        esac
        fields+=(PROXY_FIREWALL_MODE); values+=("$config_mode")
        prompt_input "Swap 大小 [512] 512M / [1] 1G (1024 MB) / [2] 2G (2048 MB) / [4] 4G (4096 MB)" "1" swap_choice || return 1
        normalized_swap="$(_proxy_normalize_swap_choice "$swap_choice")" || return 1
        fields+=(PROXY_SWAP_MB); values+=("$normalized_swap")
        mapfile -t questions <<'FIELDS'
PROXY_SSH_ALLOWLIST SSH 白名单
PROXY_SUI_ADMIN_ALLOWLIST S-UI 管理白名单
PROXY_REALITY_ALLOWLIST REALITY 允许来源（含 any）
PROXY_SSH_PUBKEYS SSH 公钥
PROXY_KOMARI_ENDPOINT Komari 主控地址
FIELDS
        local question
        for question in "${questions[@]}"; do
            key="${question%% *}"
            if [[ "$config_mode" == cloud-sg ]]; then
                case "$key" in PROXY_SSH_ALLOWLIST|PROXY_SUI_ADMIN_ALLOWLIST|PROXY_SSH_PUBKEYS) continue ;; esac
            fi
            label="${question#* }"
            prompt_input "$label（可留空）" "" value || return 1
            if [[ -n "$value" ]]; then fields+=("$key"); values+=("$value"); fi
        done
    fi
    if (( ${#fields[@]} )); then
        "${VPSKIT_PYTHON:-python3}" - "$stage/config" "${fields[@]}" "${values[@]}" <<'PY' || return 1
from pathlib import Path
import sys
path = Path(sys.argv[1])
count = (len(sys.argv) - 2) // 2
settings = dict(zip(sys.argv[2:2+count], sys.argv[2+count:]))
lines = []
written = set()
for line in path.read_text().splitlines():
    key = line.partition("=")[0]
    if key in settings:
        line = f'{key}="{settings[key]}"'
        written.add(key)
    lines.append(line)
for key in settings.keys() - written:
    lines.append(f'{key}="{settings[key]}"')
path.write_text("\n".join(lines) + "\n")
PY
    fi
    _proxy_rt parse-config --config "$stage/config" >/dev/null || return 1
    chmod 0600 "$stage/config" || return 1
    if [[ "$replace" == true ]]; then
        mv -T -- "$stage/config" "$path" || return 1
    else
        # Refuse a concurrent initializer without overwriting its result.
        ln -T -- "$stage/config" "$path" || return 1
    fi
    printf '代理配置  %s\n' "$path"
)

proxy_status_summary() {
    local root="${VPSKIT_HOST_ROOT:-/}" panel reality running listener runtime
    local state="${root%/}/etc/vpskit/proxy"
    [[ -f "$state/instance.json" ]] || { printf 'S-UI  尚未部署\n'; return 0; }
    panel="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
    reality="$(_proxy_field reality_port "$state/instance.json")" || return 1
    runtime="$(_proxy_runtime_type "$state/instance.json")"
    if [[ "$runtime" == native ]]; then
        running="$(systemctl is-active s-ui.service 2>/dev/null || true)"
        [[ -n "$running" ]] || running="未运行"
    else
        running="$(docker inspect --format '{{.State.Status}}' s-ui 2>/dev/null)" || running="未运行"
    fi
    listener="$(ss -Hltn "sport = :$reality" 2>/dev/null)" || listener=""
    if [[ -n "$listener" ]]; then listener="监听中"; else listener="未检测到监听"; fi
    printf 'S-UI  %s  %s/tcp (%s)\nREALITY  %s/tcp  %s\n' "$running" "$panel" "$runtime" "$reality" "$listener"
    if [[ -f "$state/delivery.txt" ]]; then printf '交付文件  %s/delivery.txt\n' "$state"; fi
}

proxy_audit_check() {
    local result rc=0 rows status name
    result="$(_proxy_verify json)" || rc=$?
    rows="$("${VPSKIT_PYTHON:-python3}" -c '
import json, sys
for name, check in json.load(sys.stdin)["checks"].items():
    print(check["status"], name, *check.get("failed", []))
' <<< "$result")" || return 1
    while read -r status name; do
        case "$status" in
            PASS) _audit_pass "$name" ;;
            MANUAL_CONFIRM) _audit_warn "$name（需要外部确认）" ;;
            FAIL) _audit_fail "$name" ;;
            *) return 1 ;;
        esac
    done <<< "$rows"
    # The parent audit owns the counters. A valid FAIL report is accounted for.
    [[ -n "$rows" && "$rc" -le 1 ]]
}

_proxy_report() {
    local root="${VPSKIT_HOST_ROOT:-/}" state adopted=false
    state="${root%/}/etc/vpskit/proxy"
    if [[ -f "$state/instance.json" ]]; then
        adopted="$(_proxy_field adopted "$state/instance.json" 2>/dev/null || printf 'false')"
    fi
    if [[ "$adopted" == true && ! -f "$state/delivery.json" && ! -f "$state/delivery.txt" ]]; then
        local panel_port reality_port sui_dir
        panel_port="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
        reality_port="$(_proxy_field reality_port "$state/instance.json")" || return 1
        sui_dir="$(_proxy_field sui_dir "$state/instance.json" 2>/dev/null || printf '/usr/local/s-ui')"
        printf '运行时  native (adopted)\n'
        printf 'S-UI 目录  %s\n' "$sui_dir"
        printf 'S-UI 面板端口  %s/tcp\n' "$panel_port"
        printf 'REALITY 端口  %s/tcp\n' "$reality_port"
        printf '%s\n' '说明  接管模式保留原有 S-UI 账号与节点配置，不重新生成交付密码文件。'
    elif [[ "${CLI_PROXY_SHOW_SECRETS:-false}" == true && -t 1 ]]; then
        [[ -f "$state/delivery.txt" && ! -L "$state/delivery.txt" && "$(stat -c %a -- "$state/delivery.txt")" == 600 ]] || return 1
        cat -- "$state/delivery.txt" || return 1
    else
        local url
        url="$(_proxy_field sui_panel_url "$state/delivery.json")" || return 1
        printf 'S-UI 管理地址  %s\n' "$url"
        printf 'REALITY 交付文件（0600）  %s/delivery.txt\n' "$state"
    fi
    _proxy_rt firewall-plan --root "$root" | "${VPSKIT_PYTHON:-python3}" -c '
import json, sys
from pathlib import Path
p = json.load(sys.stdin)
cloud = p.get("firewall_mode", "host-ufw") == "cloud-sg"
group = p["cloud_security_group"]
if cloud:
    print("防火墙模式  cloud-sg（云厂商安全组托管，未改动本机 SSH / UFW）")
    print("云安全组端口")
else:
    print("云安全组（IPv4/IPv6）")
    print("  1. 保留救援会话，先放行 SSH 白名单。\n  2. 同步主机 UFW 与 DOCKER-USER。")
    print("  3. 放行下列端口及来源。")
for rule in group["ingress"]:
    sources = ", ".join(rule["sources"])
    if cloud:
        print("  {}  {}/tcp".format(rule["tag"], rule["port"]) + ("  " + sources if sources else ""))
    else:
        print("    ", rule["tag"], "%s/tcp" % rule["port"], sources or "无公网来源")
if cloud:
    state = json.loads(Path(sys.argv[1]).read_text())
    port = state["sui_panel_port"]
    server = (state.get("server") or "<服务器IP>").strip("[]")
    print(f"SSH 隧道（使用现有 SSH 用户及端口，需允许 TCP 转发）：ssh -L {port}:127.0.0.1:{port} <现有SSH用户>@{server}")
else:
    print("  4. 从外网验证 SSH、面板和 REALITY，再移除旧规则。")
' "$state/instance.json" || return 1
    printf '配置  %s/instance.json\n备份  %s/var/backups/vps-init-kit/proxy/\n' "$state" "${root%/}"
}

_proxy_sync() {
    local sources panel reality inherit
    sources="$(_proxy_field ssh_allowlist "$plan")" || return 1
    panel="$(_proxy_field sui_admin_allowlist "$plan")" || return 1
    reality="$(_proxy_field reality_allowlist "$plan")" || return 1
    inherit="$(_proxy_field sui_admin_inherit_ssh "$plan")" || return 1
    [[ "$inherit" != true ]] || panel=same-as-ssh
    _ssh_allowlist_preflight "${sources:-100.64.0.0/10,fd7a:115c:a1e0::/48}" || return 1
    _proxy_firewall || return 1
    # Persist only the three ACLs. An image, SNI or username supplied in a
    # shared config must never change what is recorded as actually deployed.
    _proxy_rt ensure-instance --root "$root" --ssh-allowlist "$sources" --sui-allowlist "$panel" \
        --reality-allowlist "$reality" >/dev/null
}

_proxy_restore_native() (
    trap - ERR
    local root="${VPSKIT_HOST_ROOT:-/}" archive="$1" old="" committed=false mutable=false stopped=false
    local state="${root%/}/etc/vpskit/proxy" host="${root%/}/etc/vpskit/host.json"
    local sui_dir="${root%/}/usr/local/s-ui" db="${root%/}/usr/local/s-ui/db"
    local unit="${root%/}/etc/systemd/system/s-ui.service"
    local work plan restored_mode
    umask 077
    install -d -m 0700 -- "${sui_dir}" || return 1
    old="$(mktemp -d -- "${sui_dir}/.restore.XXXXXXXX")" || return 1
    work="$old/work"
    plan="$work/restored-plan"
    _proxy_restore_native_exit() {
        local rc=$?
        trap - EXIT ERR
        trap '' HUP INT TERM
        if [[ "$committed" == true ]]; then
            rm -rf -- "$old" || rc=1
            exit "$rc"
        fi
        rc=1
        if [[ "$mutable" == true ]]; then
            log_warn "Native S-UI 恢复未完成，正在回滚数据库、unit、代理配置和 host.json。"
            systemctl stop s-ui.service >/dev/null 2>&1 || true
            [[ ! -d "$old/db" ]] || { rm -rf -- "$db"; mv -T -- "$old/db" "$db" || true; }
            [[ ! -f "$old/s-ui.service" ]] || cp -a -- "$old/s-ui.service" "$unit" || true
            [[ ! -d "$old/state" ]] || { rm -rf -- "$state"; mv -T -- "$old/state" "$state" || true; }
            [[ ! -f "$old/host.json" ]] || cp -a -- "$old/host.json" "$host" || true
            systemctl daemon-reload >/dev/null 2>&1 || true
            systemctl start s-ui.service >/dev/null 2>&1 || log_err "原 s-ui.service 重启失败，快照: $old"
        elif [[ "$stopped" == true ]]; then
            systemctl start s-ui.service >/dev/null 2>&1 || log_err "原 s-ui.service 重启失败。"
        fi
        log_warn "恢复未提交，回滚快照保留在 $old"
        exit "$rc"
    }
    trap _proxy_restore_native_exit EXIT
    trap 'exit 130' INT TERM HUP
    install -d -m 0700 -- "$work" || return 1
    [[ ! -d "$state" ]] || cp -a -- "$state" "$old/state" || return 1
    [[ ! -f "$host" ]] || cp -a -- "$host" "$old/host.json" || return 1
    [[ ! -f "$unit" ]] || cp -a -- "$unit" "$old/s-ui.service" || return 1
    if systemctl is-active --quiet s-ui.service 2>/dev/null; then
        stopped=true
        systemctl stop s-ui.service || return 1
    fi
    mutable=true
    [[ ! -d "$db" ]] || cp -a -- "$db" "$old/db" || return 1
    _proxy_rt restore-archive --root "$root" --archive "$archive" || return 1
    _proxy_rt parse-config --root "$root" --plan "$state/instance.json" > "$plan" || return 1
    restored_mode="$(_proxy_firewall_mode "$plan")" || return 1
    if [[ "$restored_mode" == cloud-sg ]]; then _proxy_restore_guard_ufw || return 1; fi
    systemctl daemon-reload && systemctl start s-ui.service && systemctl is-active --quiet s-ui.service || return 1
    committed=true
)

_proxy_restore() (
    trap - ERR
    local root="${VPSKIT_HOST_ROOT:-/}" archive="$1" old="" committed=false mutable=false stopped=false
    local db="${root%/}/srv/data/s-ui/db" state="${root%/}/etc/vpskit/proxy"
    local compose_dir="${root%/}/srv/proxy/s-ui" host="${root%/}/etc/vpskit/host.json"
    local compose="${root%/}/srv/proxy/s-ui/compose.yaml"
    local work plan path key restored_mode meta archive_runtime
    # Reject a bad archive without taking the live service offline.
    meta="$(_proxy_rt validate-archive --root "$root" --archive "$archive")" || return 1
    archive_runtime="$("${VPSKIT_PYTHON:-python3}" -c 'import json,sys; print(json.load(sys.stdin).get("runtime","docker"))' <<< "$meta")" || return 1
    if [[ "$archive_runtime" == native ]]; then
        _proxy_restore_native "$archive"
        return $?
    fi
    umask 077
    for path in "$db" "$compose_dir" "$state" "$host"; do
        [[ ! -L "$path" ]] || { log_err "拒绝恢复到符号链接: $path"; return 1; }
    done
    install -d -m 0700 -- "${db%/*}" || return 1
    old="$(mktemp -d -- "${db%/*}/.restore.XXXXXXXX")" || return 1
    work="$old/work"
    plan="$work/restored-plan"

    # Stage a replacement beside its target, then rename on that filesystem.
    # Retain the snapshot if any rollback operation fails.
    _proxy_restore_saved_path() {
        local target="$1" saved="$2" stage
        if [[ ! -e "$saved" && ! -e "$target" && ! -L "$target" ]]; then return 0; fi
        stage="$(mktemp -d -- "${target%/*}/.proxy-rollback.XXXXXXXX")" || return 1
        if [[ -e "$saved" ]]; then
            cp -a -- "$saved" "$stage/value" || return 1
        fi
        if [[ -e "$target" || -L "$target" ]]; then
            mv -T -- "$target" "$stage/rejected" || return 1
        fi
        if [[ -e "$stage/value" ]]; then
            if ! mv -T -- "$stage/value" "$target"; then
                [[ ! -e "$stage/rejected" ]] || mv -T -- "$stage/rejected" "$target"
                return 1
            fi
        fi
        rm -rf -- "$stage"
    }
    _proxy_restore_exit() {
        local rc=$?
        trap - EXIT ERR
        trap '' HUP INT TERM
        if [[ "$committed" == true ]]; then
            rm -rf -- "$old" || rc=1
            exit "$rc"
        fi
        rc=1
        if [[ "$mutable" == true ]]; then
            log_warn "代理恢复未完成，正在回滚数据库、Compose、代理配置和 host.json。"
            if [[ -f "$compose" ]]; then _proxy_compose stop s-ui || log_err "停止待回滚的 S-UI 失败。"; fi
            local rollback_ok=true
            if [[ -d "$old/db" ]]; then
                if [[ -e "$db" || -L "$db" ]]; then
                    mv -T -- "$db" "$old/rejected-db" || rollback_ok=false
                fi
                mv -T -- "$old/db" "$db" || rollback_ok=false
            elif [[ ! -f "$old/existed-db" ]]; then
                if [[ -e "$db" || -L "$db" ]]; then mv -T -- "$db" "$old/rejected-db" || rollback_ok=false; fi
            fi
            _proxy_restore_saved_path "$compose_dir" "$old/compose" || rollback_ok=false
            _proxy_restore_saved_path "$state" "$old/state" || rollback_ok=false
            _proxy_restore_saved_path "$host" "$old/host.json" || rollback_ok=false
            if [[ "$rollback_ok" == true && -f "$state/instance.json" ]]; then
                plan="$work/previous-plan"
                local previous_mode
                if ! _proxy_rt parse-config --root "$root" --plan "$state/instance.json" > "$plan" ||
                    ! previous_mode="$(_proxy_firewall_mode "$plan")"; then
                    rollback_ok=false
                    log_err "原代理配置读取失败，保留快照: $old"
                elif [[ "$previous_mode" != cloud-sg ]] && ! _proxy_firewall; then
                    rollback_ok=false
                    log_err "原代理防火墙恢复校验失败，保留快照: $old"
                elif [[ "$previous_mode" == cloud-sg ]] && ! _proxy_restore_guard_ufw; then
                    rollback_ok=false
                    log_err "原代理 Host-Guard 防火墙恢复失败，保留快照: $old"
                fi
            fi
            # Fail closed: never publish the old container under unchecked rules.
            if [[ "$rollback_ok" == true && -f "$compose" ]]; then
                _proxy_compose up -d || log_err "原 S-UI 重启失败，请使用快照恢复: $old"
            elif [[ "$rollback_ok" != true ]]; then
                log_err "代理状态回滚未完整通过，S-UI 保持停止；快照: $old"
            fi
        elif [[ "$stopped" == true && -f "$compose" ]]; then
            _proxy_compose up -d || log_err "原 S-UI 重启失败。"
        fi
        log_warn "恢复未提交，回滚快照保留在 $old"
        exit "$rc"
    }
    trap _proxy_restore_exit EXIT
    trap 'exit 130' INT TERM HUP
    install -d -m 0700 -- "$work" || return 1
    # Snapshot every mutable path before moving the DB or restoring the archive.
    for key in compose state host.json; do
        case "$key" in
            compose) path="$compose_dir" ;;
            state) path="$state" ;;
            host.json) path="$host" ;;
        esac
        if [[ -e "$path" ]]; then cp -a -- "$path" "$old/$key" || return 1; fi
    done
    if [[ -f "$compose" ]]; then
        stopped=true
        _proxy_compose stop s-ui || return 1
    fi
    if [[ -d "$db" ]]; then touch "$old/existed-db" || return 1; fi
    mutable=true
    if [[ -d "$db" ]]; then
        mv -T -- "$db" "$old/db" || return 1
    fi
    _proxy_rt restore-archive --root "$root" --archive "$archive" || return 1
    _proxy_rt parse-config --root "$root" --plan "$state/instance.json" > "$plan" || return 1
    restored_mode="$(_proxy_firewall_mode "$plan")" || return 1
    if [[ "$restored_mode" != cloud-sg ]]; then _proxy_firewall || return 1; fi
    if [[ "$restored_mode" == cloud-sg ]]; then _proxy_restore_guard_ufw || return 1; fi
    _proxy_compose up -d && _proxy_wait_sui || return 1
    _proxy_rt provision-sui --root "$root" --plan "$plan" >/dev/null || return 1
    committed=true
)

_proxy_upgrade_native() (
    local archive stage saved committed=false sui_dir sui_bin_dir version sha_arg
    local state="${root%/}/etc/vpskit/proxy"
    sui_dir="$(_proxy_field sui_dir "$state/instance.json" 2>/dev/null || printf '/usr/local/s-ui')"
    sui_dir="${root%/}${sui_dir}"
    sui_bin_dir="$sui_dir/bin"
    version="${CLI_SUI_VERSION:-v1.6.11}"
    archive="$(_proxy_backup)" || return 1
    printf '升级前备份（0600）  %s\n' "$archive"
    stage="$work/native-stage"
    saved="$work/native-saved"
    install -d -m 0700 -- "$stage" "$saved" || return 1
    local -a stage_args=(native-stage --root "$root" --dest "$stage" --version "$version")
    [[ -z "${CLI_SUI_SHA256:-}" ]] || stage_args+=(--sha256 "$CLI_SUI_SHA256")
    _proxy_rt "${stage_args[@]}" >/dev/null || return 1
    _proxy_upgrade_native_exit() {
        local rc=$?
        trap - EXIT INT TERM HUP
        if [[ "$committed" != true ]]; then
            log_warn "Native S-UI 升级未完成，正在恢复原二进制与资源并重启服务。"
            systemctl stop s-ui.service >/dev/null 2>&1 || true
            [[ ! -f "$saved/sui" ]] || mv -f -- "$saved/sui" "$sui_dir/sui" || exit 1
            if [[ -d "$saved/bin" ]]; then
                rm -rf -- "$sui_bin_dir" || exit 1
                mv -T -- "$saved/bin" "$sui_bin_dir" || exit 1
            fi
            systemctl start s-ui.service >/dev/null 2>&1 || exit 1
        fi
        exit "$rc"
    }
    trap _proxy_upgrade_native_exit EXIT
    trap 'exit 130' INT TERM HUP
    [[ ! -f "$sui_dir/sui" ]] || cp -a -- "$sui_dir/sui" "$saved/sui" || return 1
    [[ ! -d "$sui_bin_dir" ]] || cp -a -- "$sui_bin_dir" "$saved/bin" || return 1
    systemctl stop s-ui.service || return 1
    mv -f -- "$stage/sui" "$sui_dir/sui" || return 1
    if [[ -d "$stage/bin" ]]; then
        rm -rf -- "$sui_bin_dir" || return 1
        mv -T -- "$stage/bin" "$sui_bin_dir" || return 1
    fi
    systemctl start s-ui.service && systemctl is-active --quiet s-ui.service || return 1
    committed=true
    log_ok "Native S-UI (${version}) 已完成校验升级并恢复运行。"
)

_proxy_upgrade() (
    local image="${CLI_SUI_IMAGE:-}" archive old_image old_ref rollback_ref committed=false
    local state="${root%/}/etc/vpskit/proxy"
    if [[ "$(_proxy_runtime_type "$state/instance.json")" == native ]]; then
        _proxy_upgrade_native
        return $?
    fi
    if [[ -z "$image" ]]; then image="$(_proxy_field sui_image "$plan")" || return 1; fi
    # Validate the pinned reference before touching the service or taking it offline.
    _proxy_rt parse-config --plan "$state/instance.json" --root "$root" --sui-image "$image" > "$work/upgrade-plan" || return 1
    old_image="$(docker inspect --format '{{.Image}}' s-ui)" || return 1
    old_ref="$(docker inspect --format '{{.Config.Image}}' s-ui)" || return 1
    archive="$(_proxy_backup)" || return 1
    printf '升级前备份（0600）  %s\n' "$archive"
    rollback_ref="vpskit-local/s-ui-rollback:${work##*/}"
    docker image tag "$old_image" "$rollback_ref" || return 1
    _proxy_upgrade_exit() {
        local rc=$?
        trap - EXIT INT TERM HUP
        if [[ "$committed" != true ]]; then
            log_warn "S-UI 升级未完成，正在恢复原镜像、Compose 和数据库。"
            if [[ "$old_ref" != *@sha256:* ]]; then docker image tag "$rollback_ref" "$old_ref" || exit 1; fi
            _proxy_restore "$archive" || exit 1
        fi
        docker image rm "$rollback_ref" >/dev/null || rc=1
        exit "$rc"
    }
    trap _proxy_upgrade_exit EXIT
    trap 'exit 130' INT TERM HUP
    _proxy_rt render-compose --root "$root" --plan "$work/upgrade-plan" >/dev/null || return 1
    _proxy_compose pull && _proxy_compose up -d --force-recreate && _proxy_wait_sui || return 1
    # Checks the authenticated API and waits for sing-box before committing config.
    _proxy_rt provision-sui --root "$root" --plan "$work/upgrade-plan" >/dev/null || return 1
    if [[ -f "$state/config.conf" ]]; then
        "${VPSKIT_PYTHON:-python3}" - "$state/config.conf" "$image" <<'PY' || return 1
from pathlib import Path
import os
import sys
import tempfile
p = Path(sys.argv[1])
lines = [line for line in p.read_text().splitlines() if not line.strip().startswith("PROXY_SUI_IMAGE=")]
lines.append(f'PROXY_SUI_IMAGE="{sys.argv[2]}"')
with tempfile.NamedTemporaryFile(mode="w", dir=p.parent, delete=False) as fp:
    fp.write("\n".join(lines) + "\n")
os.replace(fp.name, p)
PY
    fi
    committed=true
    log_ok "S-UI 已升级，面板健康检查及 sing-box 运行状态正常。"
)

_proxy_set_reality_port() (
    local new_port="$1" old_port fw_mode panel_port archive committed=false
    if [[ "$(_proxy_runtime_type "$state/instance.json")" == native ]]; then
        log_err "Native/Adopted S-UI 直接由 S-UI 面板/SQLite 管理入站端口，请在 S-UI 面板中修改后再执行防火墙同步。"
        return 1
    fi
    [[ "$new_port" =~ ^[0-9]+$ ]] && (( new_port >= 10000 && new_port <= 60000 )) || {
        log_err "REALITY 端口须为 10000–60000 的整数。"
        return 1
    }
    old_port="$(_proxy_field reality_port "$state/instance.json")" || return 1
    if [[ "$new_port" == "$old_port" ]]; then
        log_info "REALITY 端口已是 ${new_port}/tcp，无需变更。"
        return 0
    fi
    # Reject conflicts before the backup briefly stops S-UI.
    _proxy_rt set-reality-port --root "$root" --port "$new_port" --check-only >/dev/null || return 1
    _proxy_rt parse-config --root "$root" --plan "$state/instance.json" > "$plan" || return 1
    fw_mode="$(_proxy_firewall_mode "$plan")" || return 1
    panel_port="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
    archive="$(_proxy_backup)" || return 1
    printf '变更前备份（0600）  %s\n' "$archive"
    _proxy_set_port_exit() {
        local rc=$?
        trap - EXIT INT TERM HUP
        if [[ "$committed" != true ]]; then
            log_warn "REALITY 端口变更未完成，正在从备份恢复原端口、Compose、数据库与防火墙。"
            _proxy_restore "$archive" || exit 1
        fi
        exit "$rc"
    }
    trap _proxy_set_port_exit EXIT
    trap 'exit 130' INT TERM HUP
    _proxy_rt set-reality-port --root "$root" --port "$new_port" >/dev/null || return 1
    _proxy_rt render-compose --root "$root" --plan "$plan" >/dev/null || return 1
    _proxy_compose up -d --force-recreate && _proxy_wait_sui || return 1
    _proxy_rt provision-sui --root "$root" --plan "$plan" --update-reality-port >/dev/null || return 1
    if [[ "$fw_mode" != cloud-sg ]]; then
        _proxy_firewall || return 1
    else
        if cap_enabled host_guard; then
            _proxy_configure_guard_ufw cloud-sg "$panel_port" "$new_port" || return 1
        fi
        log_info "请同步在云安全组放行新的 REALITY 端口 ${new_port}/tcp（并移除旧端口 ${old_port}/tcp）。"
    fi
    committed=true
    log_ok "REALITY 端口已从 ${old_port}/tcp 更新为 ${new_port}/tcp，已同步更新交付文件与节点配置。"
)

proxy_command() (
    set -o pipefail
    local root="${VPSKIT_HOST_ROOT:-/}" action="${1:-status}" arg="${2:-}" proxy_lock_fd
    local state="${root%/}/etc/vpskit/proxy" work plan archive fw_mode panel_port reality_port ufw_status
    local -a archives
    case "$action" in
        init-config) _proxy_init_config "$arg"; return ;;
        status)
            proxy_status_summary || return 1
            fw_mode="$(_proxy_firewall_mode "$state/instance.json")" || return 1
            if [[ "$fw_mode" == cloud-sg ]]; then
                if cap_enabled host_guard; then
                    printf '%s\n' '防火墙模式  cloud-sg + 独立 Host-Guard（云安全组托管来源白名单，本机 UFW/nftables/Fail2ban 防护已启用）'
                    LC_ALL=C ufw status numbered || return 1
                else
                    printf '%s\n' '防火墙模式  cloud-sg（云厂商安全组托管，未启用本机 UFW）'
                fi
            else
                LC_ALL=C ufw status numbered || return 1
            fi
            if cap_enabled host_guard && declare -F edge_status_summary_line >/dev/null; then
                printf '安全防护  %s\n' "$(edge_status_summary_line)"
            fi
            komari_detect_status && _komari_print_status || return 1
            shopt -s nullglob
            archives=("${root%/}"/var/backups/vps-init-kit/proxy/*.tar.gz)
            printf '备份数量  %s\n' "${#archives[@]}"
            return ;;
        verify) proxy_verify_and_report; return ;;
        report) _proxy_report; return ;;
        sync-firewall|enable-guard|set-reality-port|backup|restore|upgrade|uninstall|adopt) ;;
        *) log_err "未知代理操作：$action"; return 1 ;;
    esac
    require_root || return 1
    _proxy_lock || return 1
    if [[ "$action" == adopt ]]; then
        local adopt_args=(adopt-native --root "$root" --firewall-mode "${CLI_PROXY_FIREWALL_MODE:-host-ufw}")
        [[ -z "$CLI_PROXY_REALITY_PORT" ]] || adopt_args+=(--reality-port "$CLI_PROXY_REALITY_PORT")
        [[ -z "$CLI_PROXY_PANEL_PORT" ]] || adopt_args+=(--panel-port "$CLI_PROXY_PANEL_PORT")
        [[ "$CLI_PROXY_WITH_GUARD" != true ]] || adopt_args+=(--with-guard)
        _proxy_rt "${adopt_args[@]}"
        if [[ -n "${CLI_SWAP_MB:-}" ]] && declare -F ensure_swap_capacity >/dev/null; then
            ensure_swap_capacity "$CLI_SWAP_MB" || return 1
        fi
        if [[ "$CLI_PROXY_WITH_GUARD" == true && "$root" == / ]]; then
            vpskit_load_capabilities || return 1
            _proxy_enable_guard --manifest-written || return 1
        fi
        return
    fi
    if [[ "$action" != restore && ! -f "$state/instance.json" ]]; then log_err "缺少代理实例。"; return 1; fi
    if [[ "$action" == enable-guard ]]; then
        [[ "$(host_profile)" == proxy ]] || { log_err "仅支持在 proxy 主机启用独立 Host-Guard。"; return 1; }
        _proxy_enable_guard
        return
    fi
    umask 077
    work="$(mktemp -d)" || return 1
    trap 'rm -rf -- "$work"' EXIT
    plan="$work/plan"
    case "$action" in
        sync-firewall)
            _proxy_parse_for_sync > "$plan" || return 1
            fw_mode="$(_proxy_firewall_mode "$plan")" || return 1
            if [[ "$fw_mode" == cloud-sg ]]; then
                if cap_enabled host_guard; then
                    panel_port="$(_proxy_field sui_panel_port "$state/instance.json")" || return 1
                    reality_port="$(_proxy_field reality_port "$state/instance.json")" || return 1
                    _proxy_configure_guard_ufw cloud-sg "$panel_port" "$reality_port" || return 1
                    log_info "独立 Host-Guard UFW 规则已同步；请在云厂商控制台核对以下云安全组端口清单。"
                else
                    log_info "cloud-sg 模式跳过本机 UFW / DOCKER-USER；请在云厂商控制台核对以下云安全组端口清单。"
                fi
                _proxy_rt firewall-plan --root "$root" --plan "$plan" || return 1
                return 0
            fi
            log_info "即将同步代理防火墙，以下为有效白名单（caller_covered 表示当前 SSH 来源是否已覆盖）："
            _proxy_preview "$(firewall_detect_caller_ip)" sync < "$plan" || return 1
            _proxy_sync ;;
        set-reality-port)
            [[ -n "$arg" ]] || { log_err "请指定新的 REALITY 端口（10000–60000）。"; return 1; }
            _proxy_set_reality_port "$arg" && proxy_verify_and_report ;;
        backup)
            archive="$(_proxy_backup "$arg")" || return 1
            printf '代理备份（0600）  %s\n' "$archive" ;;
        restore)
            [[ -f "$arg" ]] || { log_err "请指定代理备份归档。"; return 1; }
            case "$(host_profile)" in proxy|uninitialized) ;; *) log_err "当前主机模式与代理恢复不兼容。"; return 1 ;; esac
            [[ "${NON_INTERACTIVE:-false}" == true ]] || prompt_confirm_yes "恢复 $arg 并替换代理数据" || return 1
            _proxy_restore "$arg" && proxy_verify_and_report ;;
        upgrade)
            local CLI_SUI_IMAGE="${CLI_SUI_IMAGE:-}"
            if [[ "$arg" == --sui-image ]]; then CLI_SUI_IMAGE="${3:?缺少固定镜像版本}"; fi
            _proxy_parse > "$plan" && _proxy_upgrade ;;
        uninstall)
            fw_mode="$(_proxy_firewall_mode "$state/instance.json")" || return 1
            if [[ "$fw_mode" == cloud-sg ]]; then
                if cap_enabled host_guard; then
                    prompt_confirm_yes "备份并卸载 S-UI，清理代理服务 UFW 规则，保留 SSH 与独立 Host-Guard" || return 1
                else
                    prompt_confirm_yes "备份并卸载 S-UI（cloud-sg 模式不修改本机防火墙）" || return 1
                fi
            else
                prompt_confirm_yes "备份并卸载 S-UI，恢复 22/tcp 访问" || return 1
            fi
            archive="$(_proxy_backup)" || return 1
            printf '卸载前备份（0600）  %s\n' "$archive"
            if [[ "$(_proxy_runtime_type "$state/instance.json")" == native ]]; then
                systemctl disable --now s-ui.service || return 1
            else
                _proxy_compose down || return 1
            fi
            if [[ "$fw_mode" != cloud-sg ]]; then firewall_remove_proxy_rules true || return 1; fi
            if [[ "$fw_mode" == cloud-sg ]] && command -v ufw >/dev/null; then
                _proxy_prune_guard_ufw_rules || return 1
                ufw_status="$(LC_ALL=C ufw status)" || return 1
                if grep -q '^Status: active$' <<< "$ufw_status"; then ufw reload >/dev/null || return 1; fi
            fi
            rm -f -- "$state/ssh-policy.sha256" || return 1
            if [[ "${CLI_PROXY_PURGE_DATA:-false}" == true || "$arg" == --purge-data ]]; then
                if [[ "$(_proxy_runtime_type "$state/instance.json")" == native ]]; then
                    local adopted sui_dir
                    adopted="$(_proxy_field adopted "$state/instance.json" 2>/dev/null || printf 'false')"
                    sui_dir="$(_proxy_field sui_dir "$state/instance.json" 2>/dev/null || printf '/usr/local/s-ui')"
                    rm -rf -- "$state" || return 1
                    if [[ "$adopted" == true ]]; then
                        log_info "该实例为接管模式（adopted），已保留原有安装目录 ${sui_dir}。"
                    else
                        rm -rf -- "${root%/}${sui_dir}" "${root%/}/etc/systemd/system/s-ui.service" || return 1
                        systemctl daemon-reload >/dev/null 2>&1 || true
                    fi
                else
                    rm -rf -- "${root%/}/srv/data/s-ui" "$state" "${root%/}/srv/proxy/s-ui" || return 1
                fi
            fi
            log_ok "S-UI 已卸载。"
            if cap_enabled host_guard; then
                log_info "独立 Host-Guard 仍在运行；可通过 sudo vpskit --edge-rollback && sudo vpskit --edge-rollback --finish 受控回滚。"
            fi ;;
    esac
)

proxy_manage_menu() {
    local choice arg
    while true; do
        ui_screen_header "运维工具箱 > 代理部署与维护" "S-UI、REALITY、双栈防火墙和 Komari 探针" "vpskit --proxy status"
        printf '%s\n' '  [1] 初始化配置    [2] 预览计划    [3] 部署 / 继续部署' \
            '  [4] 运行状态      [5] 验证部署    [6] 交付报告' \
            '  [7] 同步防火墙    [8] 备份        [9] 恢复备份' \
            '  [10] 升级 S-UI    [11] 卸载       [12] Komari 探针管理'
        if cap_enabled host_guard; then
            echo '  [13] 独立安全防护 (管理 Host-Guard)'
        else
            echo '  [13] 开启独立安全防护 (Host-Guard，无 Web 面板)'
        fi
        echo '  [14] 修改 REALITY 端口'
        printf '%s\n' '  [15] 采用已有 Native S-UI（只读发现）' \
            '  [16] REALITY Guard 状态 / strikes / 重置' \
            '  [17] CN 双栈准入管理 (status/sync/on/off)'
        echo '  [0] 返回'
        prompt_input "请选择操作" "0" choice || return 1
        case "$choice" in
            0|q|Q) return 0 ;;
            1) prompt_input "配置文件路径（留空使用默认路径）" "" arg; proxy_command init-config "$arg" ;;
            2) proxy_profile_plan ;;
            3) proxy_profile_apply ;;
            4) proxy_command status ;;
            5) proxy_command verify ;;
            6) if prompt_confirm "在当前终端显示交付密码和 REALITY 链接？" n; then
                   CLI_PROXY_SHOW_SECRETS=true proxy_command report
               else proxy_command report; fi ;;
            7) prompt_confirm_yes "同步双栈代理防火墙" && proxy_command sync-firewall ;;
            8) proxy_command backup ;;
            9) prompt_input "备份归档路径" "" arg; proxy_command restore "$arg" ;;
            10) prompt_input "固定 S-UI 镜像（留空沿用当前版本）" "" arg; CLI_SUI_IMAGE="$arg" proxy_command upgrade ;;
            11) if prompt_confirm "同时删除 S-UI 数据及交付凭据？" n; then
                    CLI_PROXY_PURGE_DATA=true proxy_command uninstall
                else proxy_command uninstall; fi ;;
            12) run_module_komari ;;
            13) if cap_enabled host_guard; then
                    run_module_edge_menu
                elif prompt_confirm_yes "开启独立 Host-Guard 防护（复用现有 nftables + Fail2ban 规则，不安装 Web 面板）"; then
                    if proxy_command enable-guard; then vpskit_load_capabilities || true; fi
                fi ;;
            14) local cur_port
                cur_port="$(_proxy_field reality_port "${VPSKIT_HOST_ROOT:-/}/etc/vpskit/proxy/instance.json" 2>/dev/null || true)"
                if [[ -n "$cur_port" ]]; then printf '当前 REALITY 端口：%s/tcp\n' "$cur_port"; fi
                prompt_input "请输入新的 REALITY 端口（10000–60000，留空取消）" "" arg
                if [[ -n "$arg" ]] && prompt_confirm_yes "将 REALITY 端口修改为 ${arg}/tcp（自动备份并同步防火墙）"; then
                    proxy_command set-reality-port "$arg"
                fi ;;
            15) local adopt_reality adopt_panel
                prompt_input "已有 REALITY 端口（留空自动发现，多个端口时必须填写）" "" adopt_reality
                prompt_input "已有 S-UI 面板端口（留空自动发现）" "" adopt_panel
                CLI_PROXY_REALITY_PORT="$adopt_reality" CLI_PROXY_PANEL_PORT="$adopt_panel" proxy_command adopt ;;
            16) prompt_input "输入 status、strikes 或 reset（留空取消）" "status" arg
                case "$arg" in
                    status|strikes) edge_cli --reality-guard "$arg" ;;
                    reset) prompt_confirm_yes "清除全部 REALITY strikes 状态" && edge_cli --reality-guard reset ;;
                    *) log_warn "无效 REALITY Guard 操作。" ;;
                esac ;;
            17) prompt_input "输入 status、sync、on 或 off（留空取消）" "status" arg
                case "$arg" in
                    status|sync) edge_cli --cn-allow "$arg" ;;
                    on|off)
                        printf '%s\n' '启用前请先将海外固定管理员 IP 加入 host-global 白名单，否则可能锁死远程管理。'
                        prompt_confirm_yes "确认切换 CN 双栈准入为 $arg" && edge_cli --cn-allow "$arg" ;;
                    *) log_warn "无效 CN 准入操作。" ;;
                esac ;;
            *) log_warn "无效选项。" ;;
        esac || log_warn "操作已取消或未完成。"
    done
}

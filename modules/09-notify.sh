#!/usr/bin/env bash
# vps-init-kit generic webhook alert patrol, SSH login hook and VPN failover.
_notify_root() { printf '%s' "${VPSKIT_HOST_ROOT:-/}"; }
_notify_py() {
    local root="${VPSKIT_HOST_ROOT:-/}" has_root=false arg
    for arg in "$@"; do [[ "$arg" == --root || "$arg" == --root=* ]] && has_root=true; done
    local -a args
    if [[ "$has_root" == true ]]; then args=("$@"); else args=(--root "$root" "$@"); fi
    PYTHONDONTWRITEBYTECODE=1 "${VPSKIT_PYTHON:-python3}" "${VPSKIT_ROOT}/lib/vpskit_notify.py" "${args[@]}"
}
_notify_cfg_enabled() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    [[ -f "${root%/}/etc/vpskit/notify.json" ]] || return 1
    "${VPSKIT_PYTHON:-python3}" - "$root" <<'PY'
import json,sys
try:
    with open(sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json', encoding='utf-8') as f:
        print('true' if json.load(f).get('enabled') else 'false')
except Exception:
    print('false')
PY
}
notify_install_units() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    _notify_py refresh-units --repo-root "$VPSKIT_ROOT" >/dev/null || return 1
    if [[ "$root" == / ]]; then
        systemctl daemon-reload || return 1
        [[ "$(_notify_cfg_enabled)" == true ]] && systemctl enable --now vpskit-alert-patrol.timer || true
    fi
}
notify_remove_units() {
    local root="${VPSKIT_HOST_ROOT:-/}"
    if [[ "$root" == / ]]; then systemctl disable --now vpskit-alert-patrol.timer vpskit-alert-patrol.service 2>/dev/null || true; fi
    rm -f -- "${root%/}/etc/systemd/system/vpskit-alert-patrol.timer" "${root%/}/etc/systemd/system/vpskit-alert-patrol.service"
    [[ "$root" == / ]] && systemctl daemon-reload 2>/dev/null || true
}
notify_install_ssh_hook() {
    local root="${VPSKIT_HOST_ROOT:-/}" pam hook line
    pam="${root%/}/etc/pam.d/sshd"; hook="${root%/}/usr/local/libexec/vpskit-ssh-notify"
    line='session optional pam_exec.so seteuid /usr/local/libexec/vpskit-ssh-notify # vpskit-ssh-notify'
    [[ ! -L "$pam" && ! -L "$hook" ]] || { log_err "拒绝修改 PAM 或 SSH 通知钩子符号链接"; return 1; }
    mkdir -p -- "$(dirname "$pam")" "$(dirname "$hook")"
    if [[ "$root" == / ]] && declare -F backup_register_target >/dev/null; then backup_register_target /etc/pam.d/sshd || return 1; fi
    local tmp; tmp="$(mktemp)" || return 1
    if [[ -f "$pam" ]]; then grep -vF "$line" "$pam" >"$tmp" || true; else : >"$tmp"; fi
    printf '%s\n' "$line" >>"$tmp"
    chmod 0644 "$tmp" && mv -f -- "$tmp" "$pam"
    cat >"$hook" <<EOF2
#!/bin/sh
python3 "$VPSKIT_ROOT/lib/vpskit_notify.py" --root "$root" ssh-event </dev/null >/dev/null 2>&1 &
exit 0
EOF2
    chmod 0755 "$hook"
}
notify_remove_ssh_hook() {
    local root="${VPSKIT_HOST_ROOT:-/}" pam hook line
    pam="${root%/}/etc/pam.d/sshd"; hook="${root%/}/usr/local/libexec/vpskit-ssh-notify"
    line='session optional pam_exec.so seteuid /usr/local/libexec/vpskit-ssh-notify # vpskit-ssh-notify'
    [[ ! -L "$pam" && ! -L "$hook" ]] || return 1
    if [[ -f "$pam" ]]; then local tmp; tmp="$(mktemp)" || return 1; grep -vF "$line" "$pam" >"$tmp" || true; chmod 0644 "$tmp"; mv -f -- "$tmp" "$pam"; fi
    rm -f -- "$hook"
}
notify_setup_wizard() {
    local root="${VPSKIT_HOST_ROOT:-/}" enabled="y" ssh="n" vpn_enabled="n" cf_token="" cf_zone="" cf_record="" host_label=""
    local webhook_url="" webhook_token="" existing_url="" existing_token=""
    _notify_py init-config >/dev/null || return 1
    existing_url="$(${VPSKIT_PYTHON:-python3} - "$root" <<'PY'
import json,sys
try:
    c=json.load(open(sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json',encoding='utf-8'))
    print(c.get('channels',{}).get('webhook',{}).get('url',''))
except Exception: pass
PY
)"
    existing_token="$(${VPSKIT_PYTHON:-python3} - "$root" <<'PY'
import json,sys
try:
    c=json.load(open(sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json',encoding='utf-8'))
    print(c.get('channels',{}).get('webhook',{}).get('token',''))
except Exception: pass
PY
)"
    if [[ -t 0 || -r /dev/tty ]]; then
        prompt_input "启用通知巡检" "y" enabled
        prompt_input "告警 Webhook URL（如 http://127.0.0.1:18080/v1/notify）" "${existing_url:-http://127.0.0.1:18080/v1/notify}" webhook_url
        prompt_input "Bearer Token（可选，alert-relay 填 SOURCE_API_TOKEN；留空保留现值）" "" webhook_token
        prompt_input "主机标识 host_label（可选，留空自动使用主机名）" "" host_label
        prompt_input "启用 SSH 登录提醒 PAM 钩子" "n" ssh
        prompt_input "启用 VPN V4→V6→WARP 防断链" "n" vpn_enabled
        prompt_input "Cloudflare API Token（可选）" "" cf_token
        prompt_input "Cloudflare Zone ID（可选）" "" cf_zone
        prompt_input "Cloudflare A 记录名（可选）" "" cf_record
    else
        webhook_url="${existing_url:-http://127.0.0.1:18080/v1/notify}"
    fi
    [[ "${enabled,,}" =~ ^(y|yes|true|1)$ ]] && enabled=true || enabled=false
    [[ "${ssh,,}" =~ ^(y|yes|true|1)$ ]] && ssh=true || ssh=false
    [[ "${vpn_enabled,,}" =~ ^(y|yes|true|1)$ ]] && vpn_enabled=true || vpn_enabled=false
    "${VPSKIT_PYTHON:-python3}" - "$root" "$enabled" "$ssh" "$vpn_enabled" "$webhook_url" "$webhook_token" "$existing_token" "$host_label" "$cf_token" "$cf_zone" "$cf_record" <<'PY'
import json,os,sys,tempfile
root,enabled,ssh,vpn,url,token,old_token,label,cf_token,cf_zone,cf_record=sys.argv[1:]
p=root.rstrip('/')+'/etc/vpskit/notify.json'
with open(p,encoding='utf-8') as f: c=json.load(f)
c['schema_version']=2
c['enabled']=enabled=='true'
c['host_label']=label
c['ssh_login']=dict(c.get('ssh_login') or {}, enabled=ssh=='true')
channels=c.get('channels') if isinstance(c.get('channels'),dict) else {}
webhook=dict(channels.get('webhook') or {})
webhook.update(enabled=enabled=='true', url=url, token=token or old_token, headers=dict(webhook.get('headers') or {}))
c['channels']={'webhook':webhook}
vpn_cfg=dict(c.get('vpn') or {}); vpn_cfg['enabled']=vpn=='true'
if cf_token or cf_zone or cf_record:
    old=dict(vpn_cfg.get('cf_failover') or {})
    old.update(enabled=bool(cf_token and cf_zone and cf_record), api_token=cf_token, zone_id=cf_zone, record_name=cf_record)
    vpn_cfg['cf_failover']=old
c['vpn']=vpn_cfg
os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.replace(tmp,p); os.chmod(p,0o600)
PY
    notify_install_units
    [[ "$ssh" == true ]] && notify_install_ssh_hook || notify_remove_ssh_hook
    if [[ "$enabled" == true ]] && prompt_confirm "立即发送一条测试告警" "n"; then notify_cli test || true; fi
    log_ok "Webhook 通知与告警配置已保存。"
}
notify_rollback() {
    local purge=false yes=false arg root="${VPSKIT_HOST_ROOT:-/}"
    for arg in "$@"; do case "$arg" in --purge) purge=true;; --yes) yes=true;; esac; done
    [[ "$yes" == true ]] || { prompt_confirm_yes "确认回滚并卸载通知巡检与 SSH 提醒" || return 1; }
    notify_remove_units; notify_remove_ssh_hook
    if [[ "$purge" == true ]]; then rm -f -- "${root%/}/etc/vpskit/notify.json" "${root%/}/var/lib/vpskit/notify/state.json"; else
        _notify_py init-config >/dev/null
        "${VPSKIT_PYTHON:-python3}" - "$root" <<'PY'
import json,sys,os
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
try:
    with open(p,encoding='utf-8') as f: c=json.load(f)
    c['enabled']=False; c.setdefault('ssh_login',{})['enabled']=False
    with open(p,'w',encoding='utf-8') as f: json.dump(c,f,indent=2); f.write('\n')
    os.chmod(p,0o600)
except FileNotFoundError: pass
PY
    fi
}
notify_cli() {
    local sub="${1:-status}"; shift || true
    case "$sub" in
        setup) notify_setup_wizard "$@";;
        init-config|status|test|patrol|vpn-check|vpn-restore|audit|refresh-units) _notify_py "$sub" "$@";;
        enable|disable)
            _notify_py init-config >/dev/null
            "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" "$sub" <<'PY'
import json,os,sys,tempfile
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
with open(p,encoding='utf-8') as f: c=json.load(f)
c['enabled']=sys.argv[2]=='enable'
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.replace(tmp,p); os.chmod(p,0o600)
PY
            if [[ "$sub" == enable ]]; then notify_install_units; else notify_remove_units; fi;;
        ssh-hook-on)
            _notify_py init-config >/dev/null || return 1
            "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,os,sys,tempfile
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
with open(p,encoding='utf-8') as f: c=json.load(f)
c.setdefault('ssh_login',{})['enabled']=True
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.replace(tmp,p); os.chmod(p,0o600)
PY
            notify_install_ssh_hook;;
        ssh-hook-off)
            if [[ -f "${VPSKIT_HOST_ROOT:-/}/etc/vpskit/notify.json" ]]; then
                "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,os,sys,tempfile
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
if os.path.islink(p): raise OSError('refusing symlink: '+p)
with open(p,encoding='utf-8') as f: c=json.load(f)
c.setdefault('ssh_login',{})['enabled']=False
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.replace(tmp,p); os.chmod(p,0o600)
PY
            fi
            notify_remove_ssh_hook;;
        rollback) notify_rollback "$@";;
        *) log_err "未知通知子命令: $sub"; return 2;;
    esac
}
notify_status_summary_line() {
    local root="${VPSKIT_HOST_ROOT:-/}" cfg="${VPSKIT_HOST_ROOT:-/}/etc/vpskit/notify.json"
    [[ -f "$cfg" ]] || { printf '未配置'; return; }
    _notify_py status --json 2>/dev/null | "${VPSKIT_PYTHON:-python3}" -c 'import json,sys
try:
 c=json.load(sys.stdin); cfg=c.get("config",{}); w=cfg.get("channels",{}).get("webhook",{}); print(("运行中" if cfg.get("enabled") else "已停用")+" ("+("WEBHOOK" if w.get("enabled") else "无通道")+" | 巡检"+("已启用" if cfg.get("patrol",{}).get("enabled",True) else "已停用")+" | VPN防断链"+("已启用" if cfg.get("vpn",{}).get("enabled") else "未启用")+")")
except Exception: print("配置异常")'
}
notify_manage_menu() {
    local choice=""
    while true; do
        ui_screen_header "主菜单 > 通知与告警" "告警 Webhook（兼容 alert-relay）、合并巡检、SSH 登录提醒与 VPN 防断链"
        printf '  [1] 初始化 / 修改 Webhook 通知配置\n  [2] 发送测试告警\n  [3] 查看告警状态\n  [4] 立即执行巡检\n  [5] VPN 检测与恢复\n  [6] SSH 登录提醒开关\n  [7] 启停定时巡检\n  [8] 干净回滚卸载（需输入 YES）\n  [0] 返回主菜单\n'
        prompt_input "请选择操作" "0" choice
        case "$choice" in
            1) notify_cli setup;;
            2) notify_cli test;;
            3) notify_cli status --json;;
            4) local dry_run="n"; prompt_input "仅预览不发送通知（y/n）" "n" dry_run; [[ "${dry_run,,}" =~ ^(y|yes|true|1)$ ]] && notify_cli patrol --dry-run --json || notify_cli patrol --json;;
            5) local vpn_choice="0"; prompt_input "VPN 操作 [1]立即检测 [2]恢复 Cloudflare A 记录" "0" vpn_choice; case "$vpn_choice" in 1) notify_cli vpn-check --json;; 2) notify_cli vpn-restore --json;; esac;;
            6) local ssh_choice="0"; prompt_input "SSH 登录提醒 [1]开启 [2]关闭" "0" ssh_choice; case "$ssh_choice" in 1) notify_cli ssh-hook-on;; 2) notify_cli ssh-hook-off;; esac;;
            7) local patrol_choice="0"; prompt_input "定时巡检 [1]启用 [2]停用" "0" patrol_choice; case "$patrol_choice" in 1) notify_cli enable;; 2) notify_cli disable;; esac;;
            8) notify_cli rollback;;
            0|q|Q) return 0;; *) log_warn "无效选项";;
        esac
    done
}

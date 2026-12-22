#!/usr/bin/env bash
# vps-init-kit notification, alert patrol, SSH login hook and VPN failover.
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
try: print("true" if json.load(open(sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json')).get('enabled') else "false")
except Exception: print("false")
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
    if [[ -f "$pam" ]]; then grep -vE '^[[:space:]]*session optional pam_exec\.so seteuid /usr/local/libexec/vpskit-ssh-notify # vpskit-ssh-notify[[:space:]]*$' "$pam" >"$tmp" || true; else : >"$tmp"; fi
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
    local root="${VPSKIT_HOST_ROOT:-/}" pam hook
    pam="${root%/}/etc/pam.d/sshd"; hook="${root%/}/usr/local/libexec/vpskit-ssh-notify"
    [[ ! -L "$pam" && ! -L "$hook" ]] || return 1
    if [[ -f "$pam" ]]; then local tmp; tmp="$(mktemp)" || return 1; grep -vE '^[[:space:]]*session optional pam_exec\.so seteuid /usr/local/libexec/vpskit-ssh-notify # vpskit-ssh-notify[[:space:]]*$' "$pam" >"$tmp" || true; chmod 0644 "$tmp"; mv -f -- "$tmp" "$pam"; fi
    rm -f -- "$hook"
}
notify_sync_smtp_relay_env() {
    local root="${VPSKIT_HOST_ROOT:-/}" env
    env="${root%/}/srv/stacks/10-smtp-relay/.env"
    [[ -f "$env" && ! -L "$env" ]] || return 1
    local host="${1-}" port="${2-}" user="${3-}" pass="${4-}" domain="${5-}" wrapper="${6-}" acme_email="${7-}"
    if (( $# < 2 )); then port=465; fi
    [[ "$host$user$pass$domain$wrapper$acme_email" != *$'\n'* && "$host$user$pass$domain$wrapper$acme_email" != *$'\r'* ]] || return 1
    [[ -n "$wrapper" && -n "$port" ]] || { [[ "$port" == 465 ]] && wrapper=yes || [[ -n "$port" ]] && wrapper=no || wrapper=""; }
    "${VPSKIT_PYTHON:-python3}" - "$root" "$host" "$port" "$user" "$pass" "$domain" "$wrapper" "$acme_email" <<'PY'
import os,sys,tempfile
root,host,port,user,pw,domain,wrapper,acme_email=sys.argv[1:]
def update(path, values, placeholders=()):
    if not os.path.isfile(path) or os.path.islink(path): return
    lines=open(path,encoding='utf-8').read().splitlines(); seen=set(); out=[]
    for line in lines:
        key=line.split('=',1)[0] if '=' in line else ''
        if key in values:
            out.append(key+'='+values[key]); seen.add(key)
        else: out.append(line)
    for key,val in values.items():
        if key not in seen: out.append(key+'='+val)
    fd,tmp=tempfile.mkstemp(dir=os.path.dirname(path)); os.fchmod(fd,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write('\n'.join(out)+'\n')
    os.replace(tmp,path); os.chmod(path,0o600)
relay_values={}
for key,val in {'SMTP_RELAY_HOST':host,'SMTP_RELAY_PORT':port,'SMTP_RELAY_USER':user,'SMTP_RELAY_PASSWORD':pw,'SMTP_SENDER_DOMAIN':domain,'SMTP_TLS_WRAPPERMODE':wrapper}.items():
    if val: relay_values[key]=val
if relay_values: update(root.rstrip('/')+'/srv/stacks/10-smtp-relay/.env', relay_values)
def update_if(path, key, old, value):
    if not os.path.isfile(path) or os.path.islink(path): return
    raw=open(path,encoding='utf-8').read().splitlines()
    if not any(line == key+'='+old for line in raw): return
    update(path,{key:value})
if domain: update_if(root.rstrip('/')+'/srv/stacks/05-vaultwarden/.env','SMTP_FROM','noreply@example.com','noreply@'+domain)
if acme_email: update_if(root.rstrip('/')+'/srv/stacks/01-npmplus/.env','ACME_EMAIL','admin@example.com',acme_email)
PY
}
notify_setup_wizard() {
    local root="${VPSKIT_HOST_ROOT:-/}" enabled="false" ssh="false" vpn_enabled="false" cf_token="" cf_zone="" cf_record="" acme_email="" smtp_host="" smtp_port="465" smtp_user="" smtp_pass="" smtp_from="" smtp_to="" bark_url="" webhook_url="" telegram_token="" telegram_chat="" relay_host="" relay_port="465" relay_user="" relay_pass="" relay_domain=""
    _notify_py init-config >/dev/null || return 1
    if [[ -t 0 || -r /dev/tty ]]; then
        prompt_input "启用通知巡检" "y" enabled
        prompt_input "SMTP 主机（留空使用本地中继）" "" smtp_host
        prompt_input "SMTP 端口" "465" smtp_port
        prompt_input "SMTP 用户名" "" smtp_user
        prompt_input "SMTP 密码" "" smtp_pass
        prompt_input "发件人" "" smtp_from
        prompt_input "收件人（逗号分隔）" "" smtp_to
        if [[ -f "${root%/}/srv/stacks/10-smtp-relay/.env" ]]; then
            prompt_input "本地中继上游主机（留空不修改）" "" relay_host
            prompt_input "本地中继上游端口" "465" relay_port
            prompt_input "本地中继上游用户名（留空不修改）" "" relay_user
            prompt_input "本地中继上游密码（留空不修改）" "" relay_pass
            prompt_input "本地中继发件域名（留空不修改）" "" relay_domain
        fi
        prompt_input "ACME 邮箱（可选，仅替换 admin@example.com）" "" acme_email
        prompt_input "Telegram Bot Token（可选）" "" telegram_token
        prompt_input "Telegram Chat ID（可选）" "" telegram_chat
        prompt_input "Bark URL（可选）" "" bark_url
        prompt_input "Webhook URL（可选）" "" webhook_url
        prompt_input "启用 SSH 登录提醒 PAM 钩子" "n" ssh
        prompt_input "启用 VPN V4→V6→WARP 防断链" "n" vpn_enabled
        prompt_input "Cloudflare API Token（可选）" "" cf_token
        prompt_input "Cloudflare Zone ID（可选）" "" cf_zone
        prompt_input "Cloudflare A 记录名（可选）" "" cf_record
    fi
    [[ "${enabled,,}" =~ ^(y|yes|true|1)$ ]] && enabled=true
    [[ "${ssh,,}" =~ ^(y|yes|true|1)$ ]] && ssh=true
    [[ "${vpn_enabled,,}" =~ ^(y|yes|true|1)$ ]] && vpn_enabled=true
    if [[ -z "$smtp_host" && -f "${root%/}/srv/stacks/10-smtp-relay/.env" && -n "$relay_host$relay_user$relay_pass$relay_domain$acme_email" ]]; then
        [[ -n "$relay_domain" ]] || { relay_domain="${smtp_from##*@}"; [[ "$relay_domain" == "$smtp_from" ]] && relay_domain=""; }
        local sync_port="$relay_port"
        [[ -n "$relay_host$relay_user$relay_pass$relay_domain" ]] || sync_port=""
        notify_sync_smtp_relay_env "$relay_host" "$sync_port" "$relay_user" "$relay_pass" "$relay_domain" "" "$acme_email" || return 1
    fi
    "${VPSKIT_PYTHON:-python3}" - "$root" "$enabled" "$ssh" "$smtp_host" "$smtp_port" "$smtp_user" "$smtp_pass" "$smtp_from" "$smtp_to" "$telegram_token" "$telegram_chat" "$bark_url" "$webhook_url" "$vpn_enabled" "$cf_token" "$cf_zone" "$cf_record" "$acme_email" <<'PY'
import json,sys,os
root=sys.argv[1]
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
with open(p,encoding='utf-8') as f: c=json.load(f)
c['enabled']=sys.argv[2]=='true'; c.setdefault('ssh_login',{})['enabled']=sys.argv[3]=='true'
smtp=c.setdefault('channels',{}).setdefault('smtp',{})
if sys.argv[4]:
    port=int(sys.argv[5] or 465)
    security={465:'ssl',587:'starttls',25:'none'}.get(port,'none')
    smtp.update(enabled=True,mode='external',host=sys.argv[4],port=port,security=security,username=sys.argv[6],password=sys.argv[7],from_addr=sys.argv[8],to_addrs=[x.strip() for x in sys.argv[9].split(',') if x.strip()])
elif os.path.isfile(sys.argv[1].rstrip('/')+'/srv/stacks/10-smtp-relay/.env'):
    smtp.update(enabled=bool(sys.argv[9]),mode='local-relay',host='127.0.0.1',port=0,security='none',from_addr=sys.argv[8],to_addrs=[x.strip() for x in sys.argv[9].split(',') if x.strip()])
if sys.argv[10] and sys.argv[11]: c['channels'].setdefault('telegram',{}).update(enabled=True,bot_token=sys.argv[10],chat_id=sys.argv[11])
if sys.argv[12]: c['channels'].setdefault('bark',{}).update(enabled=True,server_url=sys.argv[12])
if sys.argv[13]: c['channels'].setdefault('webhook',{}).update(enabled=True,url=sys.argv[13])
vpn=c.setdefault('vpn',{}); vpn['enabled']=sys.argv[14]=='true'
if sys.argv[15] or sys.argv[16] or sys.argv[17]: vpn.setdefault('cf_failover',{}).update(enabled=bool(sys.argv[15] and sys.argv[16] and sys.argv[17]),api_token=sys.argv[15],zone_id=sys.argv[16],record_name=sys.argv[17])
if sys.argv[18]:
    p2=root.rstrip('/')+'/srv/stacks/01-npmplus/.env'
    if os.path.isfile(p2) and not os.path.islink(p2):
        raw=open(p2).read().splitlines()
        if any(x == 'ACME_EMAIL=admin@example.com' for x in raw):
            with open(p2,'w') as f: f.write('\n'.join(('ACME_EMAIL='+sys.argv[18] if x == 'ACME_EMAIL=admin@example.com' else x) for x in raw)+'\n')
            os.chmod(p2,0o600)
with open(p,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.chmod(p,0o600)
PY
    notify_install_units
    [[ "$ssh" == true ]] && notify_install_ssh_hook || notify_remove_ssh_hook
    if [[ "$enabled" == true ]] && prompt_confirm "立即发送一封测试通知" "n"; then notify_cli test || true; fi
    log_ok "通知与告警配置已保存。"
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
 c=json.load(open(p)); c['enabled']=False; c.setdefault('ssh_login',{})['enabled']=False
 with open(p,'w') as f: json.dump(c,f,indent=2); f.write('\n')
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
        enable) _notify_py init-config >/dev/null; "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,sys,os
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'; c=json.load(open(p)); c['enabled']=True
with open(p,'w') as f: json.dump(c,f,indent=2); f.write('\n')
os.chmod(p,0o600)
PY
            notify_install_units
            [[ "$(_notify_py status --json 2>/dev/null | "${VPSKIT_PYTHON:-python3}" -c 'import json,sys; print("true" if json.load(sys.stdin).get("config",{}).get("ssh_login",{}).get("enabled") else "false")')" == true ]] && notify_install_ssh_hook || true;;
        disable) notify_remove_units; "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,sys,os
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'; c=json.load(open(p)); c['enabled']=False
with open(p,'w') as f: json.dump(c,f,indent=2); f.write('\n')
os.chmod(p,0o600)
PY
            ;;
        ssh-hook-on)
            _notify_py init-config >/dev/null || return 1
            "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,sys,os,tempfile
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
with open(p,encoding='utf-8') as f: c=json.load(f)
c.setdefault('ssh_login',{})['enabled']=True
fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
os.replace(tmp,p); os.chmod(p,0o600)
PY
            notify_install_ssh_hook
            ;;
        ssh-hook-off)
            if [[ -f "${VPSKIT_HOST_ROOT:-/}/etc/vpskit/notify.json" ]]; then
                "${VPSKIT_PYTHON:-python3}" - "${VPSKIT_HOST_ROOT:-/}" <<'PY'
import json,sys,os,tempfile
p=sys.argv[1].rstrip('/')+'/etc/vpskit/notify.json'
if os.path.islink(p): raise OSError('refusing symlink: '+p)
try:
    with open(p,encoding='utf-8') as f: c=json.load(f)
except FileNotFoundError:
    c=None
if c is not None:
    c.setdefault('ssh_login',{})['enabled']=False
    fd,tmp=tempfile.mkstemp(dir=os.path.dirname(p)); os.fchmod(fd,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(c,f,ensure_ascii=False,indent=2); f.write('\n')
    os.replace(tmp,p); os.chmod(p,0o600)
PY
            fi
            notify_remove_ssh_hook
            ;;
        rollback) notify_rollback "$@";;
        *) log_err "未知通知子命令: $sub"; return 2;;
    esac
}
notify_status_summary_line() {
    local root="${VPSKIT_HOST_ROOT:-/}" cfg
    cfg="${root%/}/etc/vpskit/notify.json"
    [[ -f "$cfg" ]] || { printf '未配置'; return; }
    _notify_py status --json 2>/dev/null | "${VPSKIT_PYTHON:-python3}" -c 'import json,sys
try:
 c=json.load(sys.stdin); cfg=c.get("config",{}); ch=cfg.get("channels",{}); names="/".join(k.upper() for k,v in ch.items() if v.get("enabled")); print(("运行中" if cfg.get("enabled") else "已停用")+" ("+(names or "无通道")+" | 巡检"+("已启用" if cfg.get("patrol",{}).get("enabled",True) else "已停用")+" | VPN防断链"+("已启用" if cfg.get("vpn",{}).get("enabled") else "未启用")+")")
except Exception: print("配置异常")'
}
notify_manage_menu() {
    local choice=""
    while true; do
        ui_screen_header "主菜单 > 通知与告警" "邮件中继、合并巡检、SSH 登录提醒与 VPN 防断链"
        printf '  [1] 初始化 / 修改通知配置\n  [2] 发送测试告警\n  [3] 查看告警状态\n  [4] 立即执行巡检\n  [5] VPN 检测与恢复\n  [6] SSH 登录提醒开关\n  [7] 启停定时巡检\n  [8] 干净回滚卸载（需输入 YES）\n  [0] 返回主菜单\n'
        prompt_input "请选择操作" "0" choice
        case "$choice" in
            1) notify_cli setup;;
            2) notify_cli test;;
            3) notify_cli status --json;;
            4)
                local dry_run="n"
                prompt_input "仅预览不发送通知（y/n）" "n" dry_run
                if [[ "${dry_run,,}" =~ ^(y|yes|true|1)$ ]]; then notify_cli patrol --dry-run --json; else notify_cli patrol --json; fi
                ;;
            5)
                local vpn_choice="0"
                prompt_input "VPN 操作 [1]立即检测 [2]恢复 Cloudflare A 记录" "0" vpn_choice
                case "$vpn_choice" in 1) notify_cli vpn-check --json;; 2) notify_cli vpn-restore --json;; 0) :;; *) log_warn "无效选项";; esac
                ;;
            6)
                local ssh_choice="0"
                prompt_input "SSH 登录提醒 [1]开启 [2]关闭" "0" ssh_choice
                case "$ssh_choice" in 1) notify_cli ssh-hook-on;; 2) notify_cli ssh-hook-off;; 0) :;; *) log_warn "无效选项";; esac
                ;;
            7)
                local patrol_choice="0"
                prompt_input "定时巡检 [1]启用 [2]停用" "0" patrol_choice
                case "$patrol_choice" in 1) notify_cli enable;; 2) notify_cli disable;; 0) :;; *) log_warn "无效选项";; esac
                ;;
            8) notify_cli rollback;;
            0|q|Q) return 0;; *) log_warn "无效选项";;
        esac
    done
}

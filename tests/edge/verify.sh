#!/usr/bin/env bash
# Run from an offline copy under /tmp. The only nft calls use --check inside a
# new user + network namespace. A host kernel limitation is reported separately.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
[[ "$repo" == /tmp/* ]] || { echo '请先复制仓库至 /tmp'; exit 2; }
cd "$repo"
evidence=$(mktemp -d /tmp/vpskit-edge-check.XXXXXXXX)
export TMPDIR="$evidence"
export TZ=America/New_York
exec > >(tee "$evidence/results.log") 2>&1
echo "evidence=$evidence"
real_nft=$(command -v nft || :)
mkdir "$evidence/no-services"
for cmd in docker ufw nft fail2ban-client systemctl; do
    cat > "$evidence/no-services/$cmd" <<'BLOCK'
#!/bin/sh
echo "禁止离线测试访问宿主服务" >&2
exit 97
BLOCK
    chmod 0755 "$evidence/no-services/$cmd"
done
export PATH="$evidence/no-services:$PATH"
for script in vpskit.sh modules/*.sh lib/*.sh templates/edge/npmplus/*.sh tests/edge/*.sh; do
    bash -n "$script"
done
python3 -m compileall -q lib tests/edge
./vpskit.sh --edge-render --root "$evidence/render" --config templates/edge/edge.example.json
python3 tests/edge/test_edge.py
if command -v fail2ban-regex >/dev/null; then
    echo '原生 fail2ban-regex 分支已执行'
else
    echo 'fail2ban-regex 不可用；已执行部署 filter 的时间识别、剥离、地址提取和逐样本负例断言'
fi
if [[ -n "$real_nft" ]] && unshare --user --map-root-user --net true; then
    full="$evidence/render/srv/ops/edge-runtime/nft/edge.nft"
    sed '/^    chain intel_drop_check/,$d' "$full" > "$evidence/sets.nft"
    cat >> "$evidence/sets.nft" <<'NFT'
}
add element inet vpskit_edge drop_v4 { 11.1.0.0/24, 11.1.1.0/24 }
add element inet vpskit_edge drop_v6 { 2600::/48 }
add element inet vpskit_edge f2b_guard_v4 { 192.0.2.4 timeout 43205s }
add element inet vpskit_edge f2b_scan_v6 { 2001:db8::7 timeout 60s }
destroy element inet vpskit_edge f2b_guard_v4 { 192.0.2.4 }
NFT
    unshare --user --map-root-user --net "$real_nft" -c -f "$evidence/sets.nft"
    echo 'nft --check 集合、超时与单元素删除通过'
    if unshare --user --map-root-user --net "$real_nft" -c -f "$full" > "$evidence/full-nft-check.log" 2>&1; then
        echo 'nft --check 完整表通过'
    else
        echo "完整表未通过本机内核校验，详见 $evidence/full-nft-check.log"
        head -3 "$evidence/full-nft-check.log"
        exit 1
    fi
else
    echo '缺独立网络命名空间或 nft，未执行内核检查'
    exit 1
fi

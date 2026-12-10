"""Verify the active UFW forwarding guard in each Docker filter table."""
import json
import shlex
import shutil
import sys

from ssh_whitelist import command


def iptables_bridge(match):
    if "-p" not in match or "-o" not in match or "!" in match:
        return None
    proto = match[match.index("-p") + 1]
    iface = match[match.index("-o") + 1]
    if proto not in ("tcp", "udp") or iface not in ("docker0", "br-+"):
        return None
    remaining = list(match)
    for option in ("-p", "-o", "-m"):
        if option in remaining:
            idx = remaining.index(option)
            if option == "-m" and remaining[idx + 1] != proto:
                return None
            del remaining[idx:idx + 2]
    if not remaining or (proto == "tcp" and remaining == ["--tcp-flags", "FIN,SYN,RST,ACK", "SYN"]):
        return proto, iface
    return None


def iptables_rules(raw):
    chains = {}
    for line in raw.splitlines():
        words = shlex.split(line)
        if not words:
            continue
        if words[0] in ("-N", "-P"):
            chains.setdefault(words[1], [])
        if words[0] != "-A":
            continue
        opts = words[2:]
        if "-j" not in opts and "-g" not in opts:
            continue
        jump = opts.index("-j") if "-j" in opts else opts.index("-g")
        target = opts[jump + 1]
        match = opts[:jump] + opts[jump + 2:]
        chains.setdefault(words[1], []).append((target, not match and opts[jump] == "-j", iptables_bridge(match)))
    return chains


def nft_rules(raw):
    chains = {}
    for item in json.loads(raw)["nftables"]:
        if "chain" in item:
            chain = item["chain"]
            if chain["name"] == "FORWARD" and chain.get("hook") != "forward":
                raise ValueError("FORWARD 没有绑定到 forward hook")
            chains.setdefault(chain["name"], [])
        if "rule" not in item:
            continue
        rule = item["rule"]
        target = None
        conditions = []
        for expr in rule["expr"]:
            verb, value = next(iter(expr.items()))
            if verb in ("jump", "goto"):
                target = value["target"]
            elif verb in ("drop", "accept", "return", "reject"):
                target = verb.upper()
            elif verb != "counter":
                conditions.append(expr)
        bridge = None
        if target is not None:
            proto = iface = None
            unknown = False
            for cond in conditions:
                match = cond.get("match", {})
                left, right = match.get("left", {}), match.get("right")
                if match.get("op") != "==":
                    unknown = True
                elif left in ({"meta": {"key": "l4proto"}}, {"payload": {"protocol": "ip", "field": "protocol"}},
                              {"payload": {"protocol": "ip6", "field": "nexthdr"}}):
                    proto = {6: "tcp", 17: "udp"}.get(right, right)
                elif left == {"meta": {"key": "oifname"}} and right in ("docker0", "br-*"):
                    iface = "br-+" if right == "br-*" else right
                elif left == {"&": [{"payload": {"protocol": "tcp", "field": "flags"}}, 23]} and right in (2, "syn"):
                    proto = "tcp"
                else:
                    unknown = True
            if not unknown and proto in ("tcp", "udp") and iface:
                bridge = (proto, iface)
            unconditional = not conditions and "goto" not in rule["expr"][-1]
            chains.setdefault(rule["chain"], []).append((target, unconditional, bridge))
    return chains


def verify(chains, family):
    forward = chains.get("FORWARD", [])
    for target, bare, _ in forward:
        if target == "DOCKER-USER" and bare:
            break
        if target.startswith("DOCKER-") or target in ("ACCEPT", "RETURN"):
            raise ValueError("FORWARD 在 DOCKER-USER 前存在 Docker 转发或提前放行")
    else:
        raise ValueError("FORWARD 缺少无条件跳转至 DOCKER-USER")

    prefix = "ufw" if family == "4" else "ufw6"
    user, deny = f"{prefix}-user-forward", f"{prefix}-docker-logging-deny"
    if user not in chains:
        raise ValueError(f"缺少 {user} 链")
    guarded = set()
    saw_user = False
    for target, bare, bridge in chains.get("DOCKER-USER", []):
        if bare and target == user:
            saw_user = True
        if target == "ACCEPT" or (bare and target in ("DROP", "RETURN", "REJECT")):
            break
        if target == deny and bridge and saw_user:
            guarded.add(bridge)
    if guarded != {(p, i) for p in ("tcp", "udp") for i in ("docker0", "br-+")}:
        raise ValueError("DOCKER-USER 缺少有效的 UFW 转发或 Docker 网桥 TCP/UDP 防护规则")

    for target, bare, _ in chains.get(deny, []):
        if target in ("ACCEPT", "RETURN", "REJECT"):
            break
        if target == "DROP" and bare:
            return
    raise ValueError(f"{deny} 缺少生效的 DROP")


def main(family):
    tool = "iptables" if family == "4" else "ip6tables"
    binary = shutil.which(tool) or shutil.which(tool + "-nft") or shutil.which(tool + "-legacy")
    if binary:
        chains = iptables_rules(command(binary, "-S", "-t", "filter"))
    elif shutil.which("nft"):
        chains = nft_rules(command("nft", "-j", "list", "table", "ip" if family == "4" else "ip6", "filter"))
    else:
        raise ValueError(f"缺少 {tool} 或 nft")
    verify(chains, family)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (OSError, RuntimeError, ValueError, IndexError, KeyError, TypeError) as error:
        sys.exit(str(error))

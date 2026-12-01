# Independent component entry points, including pre-install render previews.
edge_cli() {
    PYTHONDONTWRITEBYTECODE=1 python3 "${VPSKIT_ROOT}/lib/edge_cli.py" "$@"
}
edge_managed() {
    [[ -e /srv/ops/edge-runtime/state/enabled ]]
}

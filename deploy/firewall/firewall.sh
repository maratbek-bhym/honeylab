#!/bin/sh
set -u
IPT="iptables -w 10"

present() {
    $IPT -C DOCKER-USER -i hp-edge -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null &&
    $IPT -C INPUT -i hp-edge -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null &&
    $IPT -C INPUT -i hp-llm -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null
}

ensure() {
    for rule in "DOCKER-USER -i hp-edge" "INPUT -i hp-edge" "INPUT -i hp-llm"; do
        chain=${rule%% *}
        match=${rule#* }
        $IPT -C "$chain" $match -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP 2>/dev/null ||
        $IPT -I "$chain" 1 $match -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP
    done
}

case "${1:-run}" in
    check) present ;;
    run)
        trap 'exit 0' TERM INT
        while true; do
            ensure || echo "правила не применены, повтор через 5 с"
            if present; then sleep 30 & else sleep 5 & fi
            wait $!
        done ;;
esac

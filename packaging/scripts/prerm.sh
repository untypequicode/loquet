# Une fois le pare-feu parti, rien ne doit rester ouvert : les liens s'arrêtent d'abord.
if [ -d /run/systemd/system ]; then
    # Les partages et les notifications en cours.
    pkill -x loquet || true
    systemctl stop loquetd.socket loquetd.service loquet-network.socket loquet-network.service \
        loquet-refresh.timer loquet-servers.timer loquet-relay-sync.path
    systemctl stop loquet-expiry.timer 2>/dev/null || true
    systemctl stop 'loquet-imported-link@*.service'
    for link in /sys/class/net/lq-*; do
        [ ! -e "$link" ] || ip link delete dev "${link##*/}"
    done
    systemctl stop $all
fi
systemctl disable -q $system
systemctl --global disable -q $user
/usr/bin/loquetd forget-hosts || true
rm -rf /run/loquet /run/loquetd

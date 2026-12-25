# Un serveur WireGuard ordinaire ; tom et bob sont deux machines derrière lui (espaces réseau).
set -e
cd /root
umask 077
[ -f server.key ] || { wg genkey > server.key; wg genkey > pc.key; }
sysctl -qw net.ipv4.ip_forward=1
modprobe wireguard
ip link add wg0 type wireguard
ip address add 10.90.0.1/24 dev wg0
wg set wg0 listen-port 51820 private-key server.key peer "$(wg pubkey < pc.key)" allowed-ips 10.90.0.2/32
ip link set wg0 up
number=3
for name in tom bob; do
    ip netns add $name
    ip link add v-$name type veth peer name eth0 netns $name
    ip link set v-$name up
    ip address add 10.91.$number.1/30 dev v-$name
    ip -n $name link set lo up
    ip -n $name link set eth0 up
    ip -n $name address add 10.90.0.$number/32 dev lo
    ip -n $name address add 10.91.$number.2/30 dev eth0
    ip -n $name route add default via 10.91.$number.1 src 10.90.0.$number
    ip route add 10.90.0.$number/32 via 10.91.$number.2
    mkdir -p /srv/empty
    ip netns exec $name setsid python3 -m http.server 8080 -d /srv/empty > /dev/null 2>&1 &
    number=$((number + 1))
done
cat > amis.conf <<END
[Interface]
PrivateKey = $(cat pc.key)
Address = 10.90.0.2/24
[Peer]
PublicKey = $(wg pubkey < server.key)
Endpoint = 192.168.50.2:51820
AllowedIPs = 10.90.0.0/24
END

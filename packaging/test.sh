#!/usr/bin/env bash
# Installe un paquet dans de vraies distributions, et vérifie ce qu'il bloque avec du vrai trafic.
#
#   nix run .#test-linux-packages -- debian-13 [ubuntu-24.04 fedora-45 arch]
#
# Il faut KVM et Internet. Les images officielles sont gardées dans ~/.cache/loquet-images, et leur
# somme est vérifiée à chaque fois.
#
# Deux VM : `pc`, où Loquet est essayé, et `autre`, un serveur WireGuard. Derrière lui, tom est
# membre et bob ne l'est pas.
set -euo pipefail

: "${PACKAGES:?}" "${NEWER_PACKAGES:?}" "${RELAY:?}"
images=${XDG_CACHE_HOME:-$HOME/.cache}/loquet-images
mkdir -p "$images"

# --- Les images ---

fetch() { # <distribution> : affiche le chemin de son image
    local base name sums sum
    case $1 in
    debian-13)
        base=https://cloud.debian.org/images/cloud/trixie/latest
        name=debian-13-genericcloud-amd64.qcow2 sums=SHA512SUMS sum=sha512sum
        ;;
    ubuntu-24.04)
        base=https://cloud-images.ubuntu.com/releases/noble/release
        name=ubuntu-24.04-server-cloudimg-amd64.img sums=SHA256SUMS sum=sha256sum
        ;;
    fedora-*)
        base=https://dl.fedoraproject.org/pub/fedora/linux/releases/${1#fedora-}/Cloud/x86_64/images
        name=$(curl -fsSL "$base/" | grep -oE 'Fedora-Cloud-Base-Generic-[0-9.-]+\.x86_64\.qcow2' | head -1)
        sums=$(curl -fsSL "$base/" | grep -oE 'Fedora-Cloud-[0-9.-]+-x86_64-CHECKSUM' | head -1) sum=sha256sum
        ;;
    arch)
        base=https://geo.mirror.pkgbuild.com/images/latest
        name=$(curl -fsSL "$base/" | grep -oE 'Arch-Linux-x86_64-cloudimg-[0-9.]+\.qcow2' | head -1)
        sums=$name.SHA256 sum=sha256sum
        ;;
    *)
        echo "unknown distribution: $1" >&2
        return 1
        ;;
    esac
    curl -fsSL "$base/$sums" -o "$images/$1.sums"
    check() { (cd "$images" && grep -F "$name" "$1.sums" | grep -vE '^#|\.(sig|json|manifest)' | $sum --check --status -); }
    if [ ! -f "$images/$name" ] || ! check "$1"; then
        curl -fSL --no-progress-meter "$base/$name" -o "$images/$name"
        check "$1" || { echo "$name: wrong checksum" >&2; return 1; }
    fi
    echo "$images/$name"
}

# --- Les VM ---

ssh_options=(-F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o IdentitiesOnly=yes)
declare -A ports=([pc]=22011 [autre]=22012)

on() { # <vm> <commande>
    ssh "${ssh_options[@]}" -i "$work/key" -p "${ports[$1]}" root@127.0.0.1 "${@:2}" </dev/null
}
put() { # <vm> <fichiers>
    scp -q -r "${ssh_options[@]}" -i "$work/key" -P "${ports[$1]}" "${@:2}" root@127.0.0.1:/root/
}
boot() { # <vm> <image>
    local vm=$1 number=${ports[$1]: -1}
    qemu-img create -q -f qcow2 -F qcow2 -b "$2" "$work/$vm.qcow2" 12G
    mkdir "$work/$vm"
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$vm" "$vm" > "$work/$vm/meta-data"
    cat > "$work/$vm/network-config" <<END
version: 2
ethernets:
  mgmt: {match: {macaddress: "52:54:00:00:01:0$number"}, set-name: mgmt, dhcp4: true}
  lan: {match: {macaddress: "52:54:00:00:02:0$number"}, set-name: lan, addresses: [192.168.50.$number/24]}
END
    cat > "$work/$vm/user-data" <<END
#cloud-config
disable_root: false
users:
  - {name: root, ssh_authorized_keys: ["$(cat "$work/key.pub")"]}
  - {name: alice, shell: /bin/bash}
END
    genisoimage -quiet -V cidata -J -r -o "$work/$vm.iso" "$work/$vm/"
    qemu-system-x86_64 -name "loquet-$vm" -enable-kvm -cpu host -smp 2 -m 1024 -display none \
        -serial "file:$work/$vm.log" \
        -drive "file=$work/$vm.qcow2,if=virtio" -drive "file=$work/$vm.iso,media=cdrom,readonly=on" \
        -netdev "user,id=m,hostfwd=tcp:127.0.0.1:${ports[$vm]}-:22" \
        -device "virtio-net-pci,netdev=m,mac=52:54:00:00:01:0$number" \
        -netdev socket,id=l,mcast=230.0.0.78:12378,localaddr=127.0.0.1 \
        -device "virtio-net-pci,netdev=l,mac=52:54:00:00:02:0$number" </dev/null > "$work/$vm.qemu" 2>&1 &
}
wait_for() { # <vm>
    local _
    for _ in $(seq 90); do
        if on "$1" true 2>/dev/null; then
            on "$1" 'timeout 120 systemctl is-system-running --wait' || true
            return
        fi
        sleep 2
    done
    echo "$1 does not answer" >&2
    return 1
}
reboot() {
    local before
    before=$(on pc cat /proc/sys/kernel/random/boot_id)
    on pc 'systemctl reboot' || true
    while [ "$(on pc cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "$before")" = "$before" ]; do sleep 1; done
    wait_for pc
}

# --- Les vérifications ---

failures=0
ok() { # <texte> <condition>
    if eval "$2"; then
        echo "  ok     $1"
    else
        echo "  FAILED $1"
        failures=$((failures + 1))
    fi
}
PC=10.90.0.2 TOM=10.90.0.3 BOB=10.90.0.4
get() { on autre "ip netns exec $1 curl -sf -m 3 http://${3:-$PC}:$2/ > /dev/null"; }
get_soon() { local _; for _ in $(seq 10); do get "$@" && return; sleep 1; done; return 1; }
reaches() { on pc "curl -sf -m 3 http://$1:8080/ > /dev/null"; }
is_up() { on pc 'ip link show dev lq-amis > /dev/null 2>&1'; }
no_link() { local _; for _ in $(seq 15); do is_up || return 0; sleep 1; done; return 1; }
# bob passe alors par le lien : seul le pare-feu peut encore le bloquer.
let_bob_in() {
    on pc "wg set lq-amis peer \$(wg show lq-amis peers) allowed-ips $TOM/32,$BOB/32; ip route replace $BOB dev lq-amis"
}
is_filtered() {
    ok "$1: tom reaches 80" 'get_soon tom 80'
    let_bob_in
    ok "$1: tom does not reach 3500" '! get tom 3500'
    ok "$1: bob reaches nothing" '! get bob 80 && ! on autre "ip netns exec bob ping -c1 -W2 $PC > /dev/null"'
    ok "$1: this PC reaches tom, not bob" 'reaches $TOM && ! reaches $BOB'
}
drip() { on autre 'pkill -f "[d]rip.py"'; on autre 'rm -f /root/drip; (ip netns exec tom setsid python3 /root/drip.py > /dev/null 2>&1 &); sleep 2'; }
drips() { on autre 'before=$(stat -c %s /root/drip); sleep 2; [ "$(stat -c %s /root/drip)" != "$before" ]'; }
# Combien de paquets de tom arrivent sur un port fermé pendant que <commande> tourne.
leaks() {
    on pc 'rm -f /root/udp; systemctl restart udp-sink'
    on autre "(ip netns exec tom setsid timeout 60 python3 /root/flood.py $PC 5000 > /dev/null 2>&1 &); sleep 1"
    on pc "$1"
    on autre 'pkill -f [f]lood.py || true'
    on pc 'sleep 1; cat /root/udp 2> /dev/null | wc -c'
}

run() { # <distribution>
    local image install upgrade remove purge
    echo "=== $1"
    image=$(fetch "$1")
    case $1 in
    debian-* | ubuntu-*)
        local apt='DEBIAN_FRONTEND=noninteractive apt-get -qq -o DPkg::Lock::Timeout=600'
        file=$(basename "$PACKAGES"/*.deb) newer=$(basename "$NEWER_PACKAGES"/*.deb)
        install="$apt update && $apt install -y ./$file > install.log 2>&1"
        upgrade="$apt install -y ./$newer > upgrade.log 2>&1"
        remove="$apt remove -y loquet > remove.log 2>&1" purge="$apt purge -y loquet > /dev/null 2>&1"
        add="$apt install -y"
        ;;
    fedora-*)
        file=$(basename "$PACKAGES"/*.rpm) newer=$(basename "$NEWER_PACKAGES"/*.rpm)
        install="dnf install -y --nogpgcheck ./$file > install.log 2>&1"
        upgrade="dnf install -y --nogpgcheck ./$newer > upgrade.log 2>&1"
        remove='dnf remove -y loquet > remove.log 2>&1' purge=true
        add='dnf install -y'
        ;;
    arch)
        file=$(basename "$PACKAGES"/*.zst) newer=$(basename "$NEWER_PACKAGES"/*.zst)
        install="pacman-key --init > /dev/null 2>&1; pacman-key --populate > /dev/null 2>&1; pacman -Sy --noconfirm archlinux-keyring > /dev/null 2>&1; pacman -Su --noconfirm > /dev/null 2>&1; pacman -U --noconfirm ./$file > install.log 2>&1"
        upgrade="pacman -U --noconfirm ./$newer > upgrade.log 2>&1"
        remove='pacman -R --noconfirm loquet > remove.log 2>&1' purge=true
        add='pacman -S --noconfirm'
        ;;
    esac

    boot pc "$image"
    boot autre "$image"
    wait_for pc
    wait_for autre
    on pc '. /etc/os-release; echo "$PRETTY_NAME, Linux $(uname -r), $(systemctl --version | head -1)"'
    put pc "$here/vm" "$PACKAGES/$file" "$NEWER_PACKAGES/$newer"
    put autre "$here/vm" "$PACKAGES/$file" "$RELAY/bin/loquet-relay"

    echo "# Installation"
    on pc 'cp /etc/hosts hosts.before; sh vm/services.sh'
    ok "the package installs" 'on pc "$install"'
    on autre "$install"
    on autre 'cp vm/*.py .; sh vm/server.sh'
    # Un nouveau noyau, sans les modules de celui qui tourne.
    if [ "$1" = arch ]; then
        reboot
        on autre 'systemctl reboot' || true; sleep 5; wait_for autre
        on autre 'sh vm/server.sh'
    fi
    ok "no unit failed" '[ -z "$(on pc "systemctl list-units --failed --no-legend \"loquet*\"")" ]'
    ok "both tables are there" 'on pc "nft list table inet loquet > /dev/null && nft list table inet loquet_guard > /dev/null"'
    ok "other accounts are refused" '! on pc "su alice -c \"loquet status\" > /dev/null 2>&1"'
    on pc 'usermod -aG loquet alice'
    ok "alice is allowed" 'on pc "su alice -c \"loquet status\" > /dev/null"'

    echo "# Un lien importé"
    on autre 'cat amis.conf' > "$work/amis.conf"
    put pc "$work/amis.conf"
    on pc 'loquet import amis.conf > /dev/null; loquet group add jeux; loquet permission add jeux in tcp 80
        loquet permission add jeux in tcp 3600; loquet member add jeux tom; loquet device add tom portable 10.90.0.3' > /dev/null
    ok "closed: no link" '! is_up'
    on pc 'loquet open jeux --for 1h'
    is_filtered open
    ok "a simple name leads to tom" 'on pc "getent hosts portable | grep -q $TOM"'
    ok "the other hosts are unchanged" 'on pc "sed \"/^# BEGIN Loquet/,/^# END Loquet/d\" /etc/hosts | cmp - hosts.before"'

    ok "the full tunnel is refused, and says why" 'on pc "loquet vpn on amis 2>&1 || true" | grep -qi nixos'

    on pc 'loquet close jeux'
    ok "closing removes the link" no_link
    on pc 'loquet open jeux --for 1h'
    is_filtered "opened again"

    echo "# La garde"
    ok "an open port gets the packets" '
        on pc "loquet permission add jeux in udp 5000"; [ "$(leaks "sleep 2")" -gt 100 ]'
    on pc 'loquet permission remove jeux in udp 5000'
    local leaked
    leaked=$(leaks 'for i in $(seq 200); do nft flush ruleset; done')
    ok "200 times \"flush ruleset\": $leaked packets got through" '[ "$leaked" = 0 ]'
    leaked=$(leaks 'nft delete table inet loquet; sleep 1; nft -f /usr/lib/loquet/firewall.nft; systemctl reload loquet-firewall')
    ok "table deleted, then reloaded: $leaked packets got through" '[ "$leaked" = 0 ]'
    ok "nothing can delete the guard" '! on pc "nft delete table inet loquet_guard 2> /dev/null"'
    is_filtered "after that"
    leaked=$(leaks 'systemctl kill -s KILL loquet-guard; sleep 3')
    ok "guard killed: $leaked packets got through" '[ "$leaked" = 0 ]'
    is_filtered "the link came back"
    on pc 'cp /usr/lib/loquet/firewall.nft good.nft; echo broken >> /usr/lib/loquet/firewall.nft; nft flush ruleset'
    ok "the table cannot be loaded: the link stops" no_link
    ok "without the guard either, nothing is left open" 'on pc "systemctl stop loquet-guard; nft flush ruleset"; no_link && ! get tom 80'
    on pc 'cp good.nft /usr/lib/loquet/firewall.nft; systemctl restart loquet-firewall'
    is_filtered "firewall repaired"

    echo "# Mise à jour"
    drip
    ok "a connection in progress" drips
    leaked=$(leaks "$upgrade")
    ok "during the upgrade, $leaked packets got through" '[ "$leaked" = 0 ]'
    ok "the upgrade did not cut the connection" drips
    is_filtered "after the upgrade"

    echo "# Partage"
    on pc 'loginctl enable-linger alice; sleep 2; echo photo > /home/alice/p.txt; chown alice: /home/alice/p.txt'
    # Ubuntu interdit le bac à sable d'un partage.
    if on pc 'grep -qx 1 /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2> /dev/null'; then
        ok "no sandbox here: the share is refused, and says why" '
            on pc "su - alice -c \"loquet share p.txt --with tom\" 2>&1 || true" | grep -q apparmor'
        on pc 'sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0'
    fi
    ok "tom, and he alone, gets a shared file" '
        url=$(on pc "su - alice -c \"XDG_RUNTIME_DIR=/run/user/\\\$(id -u) loquet share p.txt --with tom\"" | grep -oE "http://[0-9.]+:[0-9]+/[^ ]*" | head -1)
        echo "         $url"
        [ -n "$url" ] && [ "$(on autre "ip netns exec tom curl -sf -m 5 $url")" = photo ] && ! on autre "ip netns exec bob curl -sf -m 3 $url"'

    echo "# Fin d'une ouverture, sans loquetd"
    on pc 'loquet close jeux; loquet open jeux --for 25s'
    ok "open" 'get_soon tom 80'
    drip
    on pc 'systemctl stop loquetd.socket loquetd.service; sleep 26'
    ok "at its time, everything is cut" '! drips && ! get tom 80'
    on pc 'systemctl start loquetd.socket'
    ok "the link goes away afterwards" no_link

    echo "# Autre pare-feu"
    case $1 in
    ubuntu-* | debian-*)
        on pc "$add ufw > /dev/null 2>&1; ufw allow in on mgmt > /dev/null; ufw --force enable > /dev/null"
        on pc 'loquet open jeux --for 1h'
        sleep 3
        ok "ufw alone blocks the links" '! get tom 80'
        on pc 'ufw allow in on lq-+ > /dev/null'
        ;;
    *)
        on pc "$add firewalld > /dev/null 2>&1; systemctl start dbus; systemctl enable --now firewalld 2> /dev/null; firewall-cmd -q --permanent --zone=trusted --add-interface=mgmt; firewall-cmd -q --reload"
        on pc 'loquet open jeux --for 1h'
        sleep 3
        ok "firewalld alone blocks the links" '! get tom 80'
        on pc 'firewall-cmd -q --permanent --zone=trusted --add-interface=lq-+; firewall-cmd -q --reload'
        ;;
    esac
    is_filtered "with its rule"

    echo "# Redémarrage"
    # Celui de Debian vide tout au démarrage. Celui d'Arch bloque aussi ce qui entre.
    case $1 in
    debian-* | ubuntu-*) on pc 'systemctl enable nftables 2> /dev/null' ;;
    arch)
        on pc 'systemctl disable --now firewalld 2> /dev/null; systemctl enable --now nftables 2> /dev/null'
        ok "the nftables.conf of Arch alone blocks the links" '! get tom 80'
        on pc "sed -i '/type filter hook input/a iifname \"lq-*\" accept' /etc/nftables.conf; systemctl restart nftables"
        is_filtered "with its rule"
        ;;
    esac
    reboot
    ok "everything is closed" '! get tom 80 && ! is_up'
    ok "no ordering cycle" '! on pc "journalctl -b | grep -i \"ordering cycle\""'
    ok "no unit failed" '[ -z "$(on pc "systemctl list-units --failed --no-legend \"loquet*\"")" ]'
    on pc 'loquet open jeux --for 1h'
    is_filtered "after the reboot"
    on pc 'loquet lockdown > /dev/null'
    ok "lockdown" '! get tom 80'
    reboot
    on pc 'loquet open jeux 2> /dev/null' || true
    ok "the lockdown survives a reboot" '! get tom 80'
    on pc 'loquet lockdown --lift > /dev/null'

    echo "# Par un relais"
    on autre 'mkdir -p relay; (LOQUET_RELAY_DATA=/root/relay LOQUET_RELAY_ENDPOINT=192.168.50.2 setsid ./loquet-relay > relay.log 2>&1 &); sleep 1'
    code=$(on autre 'LOQUET_RELAY_DATA=/root/relay LOQUET_RELAY_ENDPOINT=192.168.50.2 ./loquet-relay invite' 2>&1 | grep -oE 'loquet1-[A-Za-z0-9_-]+' | head -1)
    on pc "python3 vm/terminal.py 'loquet relay join' $code > /dev/null"
    code=$(on pc 'loquet relay invite marie' 2>&1 | grep -oE 'loquet1-[A-Za-z0-9_-]+' | head -1)
    on autre "python3 vm/terminal.py 'loquet relay join' $code > /dev/null"
    sleep 3
    on pc 'loquet permission add relais in tcp 80; loquet open relais --for 1h' || true
    on autre 'loquet open relais --for 1h' || true
    # shellcheck disable=SC2034
    address=$(on pc 'ip -4 -br address show dev lq-relais' | grep -oE '10\.[0-9.]+' | head -1)
    ok "marie reaches 80 through the relay" 'for _ in $(seq 15); do on autre "curl -sf -m 3 -o /dev/null http://$address:80/" && break; sleep 1; done; on autre "curl -sf -m 3 -o /dev/null http://$address:80/"'
    ok "and not 3500" '! on autre "curl -sf -m 3 -o /dev/null http://$address:3500/"'

    echo "# Désinstallation"
    on pc 'loquet open jeux --for 1h'
    get_soon tom 80 || true
    leaked=$(leaks "$remove")
    ok "during the removal, $leaked packets got through" '[ "$leaked" = 0 ]'
    ok "no link, table, unit or name is left" '
        on pc "! ip -br link | grep lq- && ! nft list tables | grep loquet && ! systemctl list-units --all --state=loaded --no-legend \"loquet*\" | grep loquet && ! find /etc/systemd -name \"loquet*\" | grep . && cmp /etc/hosts hosts.before"'
    ok "the groups are kept" 'on pc "test -s /var/lib/loquet/groups.json"'
    ok "installing again starts it again" 'on pc "$install" && on pc "systemctl is-active -q loquet-guard loquet-firewall loquetd.socket && systemctl is-enabled -q loquetd.socket && loquet status > /dev/null"'
    on pc "$remove"
    on pc "$purge"
    [ "$purge" = true ] || ok "purge forgets the groups and the keys" 'on pc "! test -e /var/lib/loquet"'
}

here=$(dirname "$(realpath "$0")")
failed=()
for distribution; do
    work=$(mktemp -d)
    # shellcheck disable=SC2064
    trap "kill \$(jobs -p) 2> /dev/null || true; rm -rf '$work'" EXIT
    ssh-keygen -q -t ed25519 -N "" -C test -f "$work/key"
    failures=0
    set +e
    run "$distribution"
    set -e
    echo "=== $distribution: $failures failed"
    [ "$failures" = 0 ] || failed+=("$distribution")
    if [ "$failures" != 0 ] && [ -n "${KEEP:-}" ]; then
        echo "kept: $work"
        trap - EXIT
        exit 1
    fi
    # shellcheck disable=SC2046
    kill $(jobs -p) 2> /dev/null || true
    wait || true
    rm -rf "$work"
    trap - EXIT
done
[ ${#failed[@]} = 0 ] || { echo "failed: ${failed[*]}"; exit 1; }

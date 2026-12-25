systemd-sysusers loquet.conf
systemd-tmpfiles --create loquet.conf || true
# Seulement dans le `.rpm`.
policy=/usr/share/selinux/packages/loquet.cil
if [ -f $policy ] && command -v selinuxenabled > /dev/null && selinuxenabled; then
    semodule -i $policy
fi

if [ "$action" = install ]; then
    systemctl enable -q $system
    systemctl --global enable -q $user
fi

# Dans un conteneur ou pendant l'installation du système, le démarrage fera le reste.
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload

if [ "$action" = install ]; then
    modprobe wireguard || true
    # Le nouveau groupe et la nouvelle action ne demandent aucun redémarrage de polkit.
    systemctl start $(for unit in $system; do
        case $unit in
        # Ils ne servent qu'au démarrage ou au réveil du PC, ou sont lancés par les autres.
        loquet-lockdown.service | loquet-servers-resume.service) ;;
        *) echo "$unit" ;;
        esac
    done)
    cat <<END
Loquet is ready. Allow your account, then log out and back in:
    sudo usermod -aG loquet \$USER
With ufw:       sudo ufw allow in on lq-+
With firewalld: sudo firewall-cmd --permanent --zone=trusted --add-interface=lq-+ && sudo firewall-cmd --reload
END
else
    # Une seule transaction, et les liens restent en marche. La garde ne redémarre pas : elle
    # couperait les liens.
    if systemctl is-active -q loquet-firewall.service; then
        systemctl reload loquet-firewall.service
    fi
    systemctl try-restart loquetd.service
fi

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
# Les groupes et les clés restent, sauf si leur suppression est demandée.
if [ "$action" = purge ]; then
    rm -rf /var/lib/loquet /var/lib/loquet-names
fi
if [ "$action" = remove ] && command -v semodule > /dev/null; then
    semodule -r loquet 2> /dev/null || true
fi

# De vrais services sur ce PC, qui écoutent avant tout pare-feu.
set -e
mkdir -p /srv/loquet-test
echo bonjour > /srv/loquet-test/index.html
cp /root/vm/services.py /root/vm/udp_sink.py /srv/
for unit in "web services.py" "udp-sink udp_sink.py"; do
    set -- $unit
    cat > "/etc/systemd/system/$1.service" <<END
[Unit]
DefaultDependencies=no
Before=loquet-firewall.service
[Service]
ExecStart=/usr/bin/python3 /srv/$2
[Install]
WantedBy=multi-user.target
END
done
systemctl daemon-reload
systemctl enable -q --now web udp-sink

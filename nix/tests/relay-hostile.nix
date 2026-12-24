# Un relais, un invitant ou un invité malveillant, et les accidents qui y ressemblent. Chaque
# partie est vérifiée même si une autre échoue.
{
  lib,
  loquetModule,
  relayImage,
}:

let
  relayNetwork = import ./relay-network.nix { inherit lib relayImage; };
  inherit (relayNetwork) relayAddress static;

  computer =
    hostName: address:
    { pkgs, ... }:
    {
      imports = [
        loquetModule
        (import ./echo.nix)
        (static "eth1" address)
      ];
      virtualisation.vlans = [ 3 ];
      networking = {
        # Le nom que reçoivent les autres.
        hostName = lib.mkForce hostName;
        primaryIPAddress = lib.mkForce address;
      };
      i18n.defaultLocale = "fr_FR.UTF-8";
      services.loquet.enable = true;
      environment.systemPackages = [ pkgs.wireguard-tools ];
    };
in
{
  name = "loquet-relay-hostile";

  nodes = {
    inherit (relayNetwork.nodes) relay;
    # Des noms que d'autres programmes cherchent sur le réseau.
    pc = computer "nas" "203.0.113.20";
    alice = computer "alice" "203.0.113.30";
    bob = computer "wpad" "203.0.113.40";
    carl = computer "carl" "203.0.113.50";
  };

  testScript = ''
    import base64
    import hashlib
    import ipaddress
    import json
    import secrets
    from contextlib import contextmanager

    STORE = "/var/lib/loquet/groups.json"
    STATE = "/var/lib/docker/volumes/relay_relay_data/_data/state.json"
    failed = []

    @contextmanager
    def part(name):
        """Note l'échec, et passe à la suite."""
        with subtest(name):
            try:
                yield
                print(f"CONSTAT {name} : bon")
            except Exception as error:
                print(f"CONSTAT {name} : ÉCHEC, {error}")
                failed.append(name)

    def compose(args):
        relay.succeed(f"cd /etc/relay && docker compose {args}")

    def loquet(args):
        return f"LANG=fr_FR.UTF-8 timeout 100 loquet {args} 2>&1"

    def run(machine, *commands):
        for args in commands:
            output = machine.succeed(loquet(args))
        return output

    def refused(machine, args, explanation):
        status, output = machine.execute(loquet(args))
        t.assertEqual(status, 1, output)
        t.assertIn(explanation, output)

    def invite(machine, member):
        output = run(machine, f"relay invite {member}")
        return next(word for word in output.split() if word.startswith("loquet1-"))

    def address_of(machine, member):
        for group in json.loads(machine.succeed("loquet status --json"))["groups"]:
            for known in group["members"]:
                if known["name"] == member and known["devices"]:
                    return known["devices"][0]["addresses"][0]
        return None

    def devices(machine):
        groups = json.loads(machine.succeed("loquet status --json"))["groups"]
        return {m["name"]: [d["name"] for d in m["devices"]] for g in groups for m in g["members"]}

    def hosts(machine):
        lines = machine.succeed("cat /var/lib/loquet-names/hosts").split("# Loquet")[1].splitlines()
        return [line.split()[1] for line in lines if line.strip()]

    def relay_of(machine):
        return json.loads(machine.succeed(f"cat {STORE}"))["links"]["lq-relais"]["relay"]

    def with_inviter_at(code, address):
        """Le même code, donné par un invitant qui annonce une autre adresse."""
        content = code.removeprefix("loquet1-")
        content = bytearray(base64.urlsafe_b64decode(content + "=" * (-len(content) % 4))[:-4])
        start = 66 + int.from_bytes(content[64:66], "big") + 32
        content[start:start + 4] = ipaddress.ip_address(address).packed
        content += hashlib.sha256(content).digest()[:4]
        return "loquet1-" + base64.urlsafe_b64encode(content).decode().rstrip("=")

    @contextmanager
    def local_network(machine, address):
        machine.succeed(
            "ip link add lan type dummy", f"ip address add {address}/24 dev lan", "ip link set lan up"
        )
        machine.sleep(8)
        try:
            yield
        finally:
            machine.succeed("ip link delete lan")
            machine.sleep(8)

    def write_state(content):
        """Par morceaux : une commande a une longueur limitée."""
        encoded = base64.b64encode(content.encode()).decode()
        relay.succeed("rm -f /tmp/state")
        for start in range(0, len(encoded), 60000):
            relay.succeed(f"printf %s {encoded[start:start + 60000]} >> /tmp/state")
        relay.succeed(f"base64 -d /tmp/state > {STATE}")

    def cancel(machine, member):
        machine.execute(loquet(f"relay cancel {member}"))

    start_all()
    for machine in [relay, pc, alice, bob, carl]:
        machine.wait_for_unit("multi-user.target")
    relay.wait_for_unit("docker.service")
    relay.succeed("docker load < /etc/loquet-relay.tar.gz")
    compose("up -d --no-build --wait")
    first = relay.succeed(
        "docker exec relay-loquet-relay-1 loquet-relay invite ${relayAddress} 2>/dev/null"
    ).strip()
    run(pc, f"relay join {first}")
    CONTROL = relay_of(pc)["control"]
    NETWORK = CONTROL.removesuffix(".0.1")

    with part("3. un relais qui invente des réponses n'occupe pas loquetd"):
        invite(pc, "zoe")
        compose("stop")
        state = json.loads(relay.succeed(f"cat {STATE}"))
        random = lambda size: base64.b64encode(secrets.token_bytes(size)).decode()
        saved = json.dumps(state)
        for _ in range(1500):
            state["invitations"][random(32)] = {
                "inviter": next(iter(state["keys"])),
                "address": None,
                "expires": 4000000000,
                "guest": {"key": random(32), "request": random(90), "accepted": False, "reply": None},
            }
        write_state(json.dumps(state))
        compose("start")
        pc.sleep(25)
        changes = []
        for _ in range(10):
            changes.append(pc.succeed(f"stat -c %Y.%Z {STORE}; stat -c %y /run/loquet/openings-changed"))
            pc.sleep(1)
        cancelled = relay_of(pc)["cancelled"]
        compose("stop")
        write_state(saved)
        compose("start")
        cancel(pc, "zoe")
        t.assertEqual(len(set(changes)), 1, "loquetd refait tout à chaque réponse")
        t.assertEqual(cancelled, [])

    with part("1 et 10. un nom reçu ne prend ni un membre ni un nom du réseau"):
        run(bob, "group add amis")
        for member in ["nas", "relais-nas"]:
            run(bob, f"member add amis {member}", f"permission add amis --member {member} in tcp 80")
        output = run(bob, f"relay join {invite(pc, 'robert')}")
        found = devices(bob)
        t.assertEqual((found["nas"], found["relais-nas"]), ([], []))
        t.assertEqual(found["relais-nas-2"], ["relais-nas-2-nas"])
        t.assertIn("relais-nas-2", output)
        pc.wait_until_succeeds("loquet relay list | grep 'robert: '", timeout=30)
        t.assertEqual(devices(pc)["robert"], ["robert-wpad"])
        for machine in [pc, bob]:
            t.assertFalse({"nas", "wpad"} & set(hosts(machine)))

    with part("1. un membre désigné par son nom reçoit l'appareil"):
        run(carl, "group add amis", "member add amis paul")
        run(carl, f"relay join {invite(pc, 'carl')} --member paul")
        t.assertEqual(devices(carl)["paul"], ["paul-nas"])
        run(pc, "member remove relais carl")
        run(carl, "group remove amis", "group remove relais")
        carl.wait_until_succeeds("loquet link remove lq-relais", timeout=60)

    with part("2. un invitant ne prend pas l'adresse d'une machine du réseau local"):
        code = invite(pc, "dave")
        with local_network(carl, f"{NETWORK}.77.1"):
            refused(carl, f"relay join {with_inviter_at(code, f'{NETWORK}.77.9')}", "réseau local")
        cancel(pc, "dave")

    with part("2. un invitant ne prend pas l'adresse du serveur DNS"):
        code = invite(pc, "erin")
        carl.succeed("cp --remove-destination $(realpath /etc/resolv.conf) /tmp/resolv.conf || true")
        carl.succeed(f"rm -f /etc/resolv.conf; echo 'nameserver {NETWORK}.88.9' > /etc/resolv.conf")
        try:
            refused(carl, f"relay join {with_inviter_at(code, f'{NETWORK}.88.9')}", "DNS")
        finally:
            carl.succeed("cp /tmp/resolv.conf /etc/resolv.conf || true")
            cancel(pc, "erin")

    with part("2. un invité non plus"):
        code = invite(pc, "alice")
        reserved = next(iter(relay_of(pc)["invitations"].values()))["step"]["Open"]["address"]
        with local_network(pc, reserved.rsplit(".", 1)[0] + ".254"):
            alice.execute(loquet(f"relay join {code}"))
            pc.sleep(10)
            t.assertIsNone(address_of(pc, "alice"))
        cancel(pc, "alice")
        cancel(alice, "relais-nas")
        cancel(alice, "nas")

    with part("6. un invité garde l'adresse réservée par le relais"):
        alice.wait_until_succeeds("loquet relay list | grep 'Aucun relais'", timeout=60)
        code = invite(pc, "alice")
        alice.succeed("systemctl stop loquet-relay-sync.path")
        run(alice, f"relay join {code}")
        alice.succeed("systemctl stop loquet-relay-sync.service loquetd.service")
        reserved = next(iter(relay_of(alice)["joins"].values()))["address"]
        chosen = f"{NETWORK}.99.9"
        alice.succeed(f"sed -i 's/\"{reserved}\"/\"{chosen}\"/g' {STORE}")
        alice.succeed("systemctl restart loquet-imported-link@lq-relais.service")
        alice.succeed("systemctl start loquet-relay-sync.path")
        pc.wait_until_succeeds(
            "loquet relay list | grep 'alice: alice' || journalctl -u loquetd | grep 'alice.*UnsafeAddress'",
            timeout=60,
        )
        t.assertIsNone(address_of(pc, "alice"))

    with part("7. le code ne passe pas par les arguments"):
        run(carl, "status")
        code = invite(pc, "carl")
        carl.succeed(f"echo {code} > /root/code")
        carl.succeed(
            "systemd-run -u joining -E LANG=fr_FR.UTF-8 -E PATH=/run/current-system/sw/bin sh -c '(sleep 3; cat /root/code) | "
            "/run/current-system/sw/bin/loquet relay join > /tmp/joined 2>&1'"
        )
        carl.sleep(4)
        carl.fail("cat /proc/[0-9]*/cmdline 2>/dev/null | grep -a 'loquet[1]-'")
        carl.wait_until_succeeds("grep 'est maintenant un membre' /tmp/joined", timeout=60)

    with part("11. le service qui parle au réseau n'est pas root, et ne peut rien demander d'autre"):
        code = invite(pc, "fred")
        pid = pc.succeed("systemctl show -P MainPID loquet-relay-sync").strip()
        uid = pc.succeed(f"stat -c %u /proc/{pid}").strip()
        t.assertNotEqual(uid, "0")
        for request in ['"lockdown"', '"status"', '"relay_list"', '{"relay_cancel":{"member":"fred"}}']:
            pc.succeed(f"echo '{request}' > /tmp/request")
            answer = pc.succeed(
                f"setpriv --reuid={uid} --regid=loquet --clear-groups "
                "socat -t5 - UNIX-CONNECT:/run/loquet/loquetd.sock < /tmp/request"
            )
            t.assertIn("not_authorized", answer)
        t.assertNotIn("COUPURE", run(pc, "status"))

    with part("8. le relais ne garde pas une adresse qui sert sur le réseau local"):
        invite(pc, "gina")
        route = f"ip route get {CONTROL}"
        pc.wait_until_succeeds(f"{route} | grep lq-relais", timeout=30)
        with local_network(pc, f"{NETWORK}.0.77"):
            pc.wait_until_fails(f"{route} | grep lq-relais", timeout=30)
            t.assertIn(CONTROL, run(pc, "status").split("Conflits")[1])
        pc.wait_until_succeeds(f"{route} | grep lq-relais", timeout=30)

    with part("5. un lien ne s'oublie pas avant que le relais sache qui est parti"):
        for member in ["fred", "gina"]:
            cancel(pc, member)
        pc.sleep(5)
        compose("stop")
        for member in [name for name, known in devices(pc).items() if known]:
            run(pc, f"member remove relais {member}")
        refused(pc, "link remove lq-relais", "oublier")
        run(pc, "link remove lq-relais --force")
        t.assertIn("Aucun relais", run(pc, "relay list"))

    t.assertEqual(failed, [])
  '';
}

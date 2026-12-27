# Loquet

[![The Loquet logo: open your PC to a friend, not to the whole Internet](docs/images/banner.en.png)](https://loquet.untypequicode.fr/en/)

**Decide who can reach what on your Linux machine, through WireGuard and Tailscale.**

**[loquet.untypequicode.fr](https://loquet.untypequicode.fr/en/)**: the documentation, with diagrams and use cases · [Français](README.fr.md)

You want to show a friend the site you are building, host a game for the evening, or lend SSH for an hour, without leaving a port open for months. With Loquet, a group of people gets exactly the ports you chose, for the time you chose, and the access closes by itself.

![Opening a group for two hours, closing it, then cutting everything](docs/images/demo.en.gif)

## What it does

- **Closed by default.** Nothing passes through your private links except what a group allows, in both directions.
- **Openings with an end.** Open a group, one member or a single port for 30 minutes, 2 hours or as long as you like. When time is up, connections in progress are cut too, even if Loquet itself is stopped. Time spent asleep counts.
- **An emergency cut.** `!` in the interface, or `loquet lockdown`, cuts every group at once. It survives a reboot, until you lift it with your password.
- **Sensitive access is flagged.** SSH, databases, remote desktop and the like ask for your password every time, and last 8 hours at most, whatever name or port range you use.
- **An answer when it does not work.** `loquet check bob 3000` says whether Bob can reach that port and, if not, why.
- **Hand over a file in one command.** `loquet share ./photos --with bob`, or drop the folder into the interface: Bob opens the address in his browser, for 2 hours. No web server to start, no port to remember.
- **Names instead of addresses.** `http://bob-desktop:3000` just works, on this PC only.
- **All your traffic through one server, when you want it.** `loquet vpn on` sends the whole Internet through a WireGuard link, DNS included. If the tunnel goes down, nothing goes around it.
- **Connected even when nobody can be reached.** A small relay on your server, and a single-use code for each friend. The relay cannot read anything.
- **Phones too.** A QR code for the WireGuard app, and a page that shows each person what is open to them.
- **Your own machines stay connected.** The devices of your Tailscale account reach each other freely, even during an emergency cut.

It also filters the ports published by Docker, warns you with a notification 5 minutes before an opening ends, imports existing WireGuard configs, and exports a group as Nix code.

| Opening a group | The emergency cut |
|---|---|
| ![The opening window says who will reach what, and until when](docs/images/open.en.png) | ![Every group is shown as cut](docs/images/lockdown.en.png) |

## Install

### NixOS

Loquet is a NixOS module, distributed as a flake.

```nix
{
  inputs.loquet.url = "github:untypequicode/loquet";

  outputs = { nixpkgs, loquet, ... }: {
    nixosConfigurations.my-pc = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        loquet.nixosModules.default
        {
          services.loquet = {
            enable = true;
            users = [ "alice" ]; # accounts allowed to use the `loquet` command
          };
        }
      ];
    };
  };
}
```

Rebuild, then **log out and back in**, so that your account joins the `loquet` group.

Loquet turns on nftables. It refuses to build if one of its links is also in `networking.firewall.trustedInterfaces`: only one of the two can decide.

### Debian, Ubuntu, Fedora, Arch

Debian 13, Ubuntu 24.04, Fedora 45 and Arch are tested. Download the package from the [releases](https://github.com/untypequicode/loquet/releases), from 1.3.0 on. With Nix, `nix build github:untypequicode/loquet#linux-packages` builds all three in `result/`. Then:

```sh
sudo apt install ./loquet_*.deb                # Debian, Ubuntu
sudo dnf install --nogpgcheck ./loquet-*.rpm   # Fedora
sudo pacman -U ./loquet-*.pkg.tar.zst          # Arch

sudo usermod -aG loquet $USER                  # then log out and back in
```

If one of these firewalls is on, let the links through it: Loquet then decides what may pass.

```sh
sudo ufw allow in on lq-+
sudo firewall-cmd --permanent --zone=trusted --add-interface=lq-+ && sudo firewall-cmd --reload
```

With your own `nftables.conf`, or the one of Arch, the rule is `iifname "lq-*" accept` in the `input` chain.

Groups, openings, shares, the emergency cut, imported links and the relay work as on NixOS. For now, the full tunnel, your own machines, the member page and everything declared in NixOS do not, and **Loquet does not filter Tailscale there**. On Ubuntu, `loquet share` refuses to run: the system forbids the sandbox that keeps a share away from the rest of your files. Uninstalling closes the links first and keeps your groups in `/var/lib/loquet`; `apt purge` deletes them.

## Use

Run `loquet` to open the interface: everything is done there from the keyboard, with menus. Everything is also available from the command line:

```sh
# A link: import the WireGuard config you were given. Its key is encrypted for this
# machine, its commands are ignored, and its DNS only serves the full tunnel.
loquet import ~/friends.conf

# A group, its members and what they may reach here
loquet group add games
loquet member add games bob                    # asks for your password
loquet device add bob bob-desktop 10.90.0.4
loquet permission add games in Minecraft       # a known service, or: in tcp 25565

# Tonight
loquet open games                              # 2 hours by default
loquet extend games --for 1h
loquet close games
```

`loquet status` shows everything and `loquet --help` lists every command. For scripts, `status`, `check`, `vpn` and `share list` take `--json`.

### Share a file or a folder

```sh
loquet share ./mockup.html --with bob          # 2 hours by default, prints the address to send
loquet share ./photos --with games --for 1d    # a member, a group, one of your PCs, or own-devices
loquet share list
loquet share stop
```

In the interface, press `p` or drop the file into the terminal. Only the people you chose can open the address, with or without Loquet on their side. It is read-only: hidden files are never served, and nothing leads out of the folder. A folder shows its `index.html`, or its list of files, and large downloads can resume.

The share goes on when you close the terminal. It ends at its time, with `share stop`, when you log out, or on reboot, and downloads in progress are cut. A single file that your editor replaces has to be shared again: share its folder to keep editing.

### What a member sees

`services.loquet.memberPage.enable = true;` gives each member a web page, at `http://<address of this PC>:7070`: the shares and ports open to them, with the time left. They only see their own. Once nothing is open to them, the page no longer answers.

### Groups declared in NixOS

A group can also live in your configuration. It is then active from boot and read-only in the interface, but you can still close it.

```nix
services.loquet = {
  links.wg-friends = {
    addresses = [ "10.90.0.2" ];
    privateKeyFile = config.age.secrets.wg-friends.path; # any file outside the Nix store
    server = {
      publicKey = "…";
      endpoint = "vpn.example.org:51820";
    };
  };

  groups.web = {
    link = "wg-friends";
    members.bob.devices.bob-desktop.addresses = [ "10.90.0.4" ];
    incoming.tcp = [ 80 443 { from = 3000; to = 3999; except = [ "T3 Code" ]; } ];
  };
};
```

`loquet export-nix games` prints this code for a group you created by hand.

### Your own machines over WireGuard

Without Tailscale, declare them yourself. Everything is open between them and this PC, both ways:

```nix
services.loquet = {
  links.wg-pair = {
    addresses = [ "10.77.0.2" ];
    privateKeyFile = config.age.secrets.wg-pair.path;
    server = {
      publicKey = "…";
      endpoint = "192.168.1.20:51820";
    };
  };
  ownDevices.desktop = {
    link = "wg-pair";
    addresses = [ "10.77.0.1" ];
  };
};
```

The other end can wait for this one: give its link a `listenPort` and no `endpoint`, and open that UDP port in its firewall. With `autoStart = false`, Loquet never starts or stops a link, except as a full tunnel: use `loquet-link-<name>.service`.

### All Internet traffic through a link

An imported WireGuard config is enough, with no group:

```sh
loquet import ~/home.conf
loquet vpn on home
loquet vpn off
loquet vpn                                     # the links that can do it, and their state
```

The first time, an imported link asks for your password. The members and your own machines keep their connections. The tunnel lets nobody in, lasts until `vpn off` or a reboot, and blocks the Internet if it goes down. IPv6 is blocked too if the link has none. A lockdown does not touch it. On a network with a sign-in page, turn it off, sign in, then turn it on again.

In NixOS, a link can also start by itself away from a network you know, recognised by the IP and MAC addresses of its router:

```nix
services.loquet.links.wg-home = {
  addresses = [ "10.90.0.2" ];
  privateKeyFile = config.age.secrets.wg-home.path;
  server = {
    publicKey = "…";
    endpoint = "vpn.example.org:51820";
  };
  fullTunnel = {
    allow = true;
    dns = [ "10.90.0.1" ];
    # allowLan = false;       cut the local network too
    # onFailure = "direct";   go direct when the tunnel is down
  };
  # Starts this link everywhere except on this network.
  startAwayFrom = {
    gateway = "192.168.1.254";
    mac = "00:00:5e:00:53:01";
  };
};
```

### Without any reachable machine: the relay

If nobody can be reached from the Internet, a small relay on any server with a public address passes the packets from one PC to the other. WireGuard still encrypts from PC to PC: the relay cannot read anything, and each PC alone decides what it opens. It needs Docker, one UDP port and about 1 MB of memory. On the server:

```sh
git clone https://github.com/untypequicode/loquet
cd loquet/relay
echo LOQUET_RELAY_ENDPOINT=relay.example.org > .env  # the name or address of this server
docker compose up -d                                 # UDP port 51877
docker compose exec loquet-relay loquet-relay invite # a code for your PC
```

Then on the PCs, with no file to edit:

```sh
loquet relay join               # on your PC, then paste the code of the server
loquet relay invite bob         # asks for your password, gives a code for Bob

loquet relay join               # on Bob's PC, then the code
```

Without commands: `a` in the interface, then "Join a relay", "Invite someone" or "Add a phone".

You and Bob are now members on each other's PC, in a group named `relais`, with nothing open: `loquet permission add relais in Minecraft`, then `loquet open relais`. The code works once, for 24 hours. Give it to Bob through a safe channel: whoever uses it first takes his place. The relay itself cannot swap a key. If Bob's PC or yours is off, everything finishes by itself later. `loquet relay list` shows where things stand, and removing Bob also removes him from the relay.

**A phone, with your router.** If your PC is connected to a router that can do WireGuard, also create a configuration for the phone there. `loquet phone bob phone.conf`, or "Add a phone" in the interface, turns it into a QR code that leads to this PC only: no DNS, and not all the Internet traffic of the phone. No relay needed.

**A phone, with the relay,** only needs the WireGuard app: `loquet relay phone bob` shows a QR code to scan with it, and gives the phone to Bob, with the same access as his other devices. It then reaches this PC by its address, for example the one that `loquet share` gives. To a file (`umask 077; loquet relay phone bob > bob.conf`, as it contains a key), the same command writes the config, for a tablet or a Windows PC. The relay must be up to date. On GrapheneOS, turn off *Always-on VPN* and *Block connections without VPN* for the WireGuard app in the VPN settings: they are on by default, and would cut the Internet of the phone.

An **Android app** is in [`android`](android), still experimental, with a [signed APK](https://github.com/untypequicode/loquet/releases/tag/android-v0.1.3): it scans the same QR code, connects, and shows what is open with the time left.

PCs only see each other in pairs, so one relay can serve several circles of friends. Back up its volume: with a new key, every link has to be made again.

A relay also works with links declared in NixOS. Allow the two keys with `loquet-relay allow <key> <key>` on the server, set `server.relay = true` on the link, and give each device its `publicKey`.

### An icon in the desktop bar

`services.loquet.tray.enable = true;` adds a StatusNotifierItem that shows whether something is open. Its menu opens a group for 2 h, closes, cuts everything, chooses the full tunnel and starts the interface. The logo only speaks of access: the tunnel is in the menu and the tooltip, and as a small sign in bars that support it.

| <img src="icons/loquet-closed.svg" width="32" alt="Grey logo, slots out of line"> | <img src="icons/loquet-open.svg" width="32" alt="Amber logo, slots in line"> | <img src="icons/loquet-lockdown.svg" width="32" alt="Red logo, no slots"> | <img src="icons/loquet-unreachable.svg" width="32" alt="Empty grey ring"> |
|:---:|:---:|:---:|:---:|
| Nothing open | Something open | Emergency cut | Loquet not responding |

### Tailscale (experimental)

This part is tested in virtual machines, but not yet with real Tailscale accounts.

With `services.tailscale.enable`, the devices of your account are recognised by themselves. A device that someone shares with you can be attached to a member with `loquet device attach`, and then follows the same rules as over WireGuard.

## How it works

```mermaid
flowchart LR
  you([You]) --> loquet["loquet<br>interface and commands, no root"]
  loquet -- socket --> loquetd["loquetd<br>root, started on demand"]
  loquetd --> nft["nftables<br>checks every packet"]
  loquetd --> links["WireGuard links and routes"]
  members([Members]) <--> nft
```

The rules live in the kernel, with their end time: once they are set, no Loquet program needs to run. `loquetd` stops after 30 seconds without a request. The design decisions are recorded in [docs/adr](docs/adr) (in French).

## Good to know

- **NixOS only**, and still young: read these limits before relying on it.
- The password protects you from mistakes, not from malware: an account in the `docker` group already has the equivalent of root.
- Loquet protects this PC only. It does not know what is blocked on the member's side.
- `tailscale ssh`, `serve`, `funnel` and Taildrop are handled by Tailscale before the firewall: Loquet does not see them.
- A PC running Loquet cannot be a Tailscale subnet router or exit node, nor use another one's.
- Rootless Docker, Swarm and Podman are not tested.

## Develop

```sh
nix develop                 # cargo, clippy, rustfmt
nix develop .#android       # gradle and the Google SDK, for android/
nix build                   # the package
nix build .#checks.x86_64-linux.openings   # one test
```

Every feature is tested through the `loquet` command, in virtual machines, with real traffic: see [nix/tests](nix/tests). Code comments, issues and design documents are in French; [GLOSSARY.md](GLOSSARY.md) gives the matching terms used in the code.

Pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[GPL-3.0](LICENSE)

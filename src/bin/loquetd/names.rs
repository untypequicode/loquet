//! Les noms simples des membres et de leurs appareils, dans le fichier des hôtes de ce
//! PC. `/etc/hosts` est un lien vers ce fichier (`nix/names.nix`).

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    error::Error,
    fmt::Write as _,
    fs::{self, File, Permissions},
    io::{self, Write as _},
    net::IpAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use loquet::protocol::{Change, Device, Group, LinkKind, Name, NameOwner, NameProblem, Refusal};

use crate::{Config, links::run, network::Network, own_devices, store::Store, tunnel::Tunnel};

/// Le même chemin que dans `nix/names.nix`. Tout le monde doit pouvoir le lire.
const HOSTS_FILE: &str = "/var/lib/loquet-names/hosts";

/// Présent si systemd-resolved tourne.
const RESOLVED_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve";

/// La plus longue partie d'un nom de domaine.
const MAX_LENGTH: usize = 63;

/// Les appareils de chaque membre.
type Members = BTreeMap<String, BTreeMap<String, Device>>;

/// Les noms qui ne sont pas à Loquet.
struct Reserved {
    pc: String,
    declared: Vec<(IpAddr, Vec<String>)>,
    /// Ceux de Mes PC que Tailscale nomme.
    own_devices: Vec<String>,
}

impl Reserved {
    fn read(config: &Config) -> io::Result<Self> {
        let hosts = fs::read_to_string(&config.hosts)?;
        let own_devices = own_devices::on_tailscale(config);
        let pc = fs::read_to_string("/proc/sys/kernel/hostname")?;
        Ok(Self {
            pc: pc
                .trim()
                .split('.')
                .next()
                .unwrap_or_default()
                .to_lowercase(),
            declared: hosts.lines().filter_map(declared_host).collect(),
            own_devices: own_devices.iter().map(|d| d.name.to_lowercase()).collect(),
        })
    }

    fn owner(&self, host: &str) -> Option<NameOwner> {
        let mut declared = self.declared.iter().flat_map(|(_, names)| names);
        if host == "localhost" || host == self.pc {
            Some(NameOwner::ThisPc)
        } else if declared.any(|name| name == host) {
            Some(NameOwner::DeclaredHost)
        } else if self.own_devices.iter().any(|name| name == host) {
            Some(NameOwner::OwnDevice)
        } else {
            None
        }
    }

    /// L'hôte dont systemd-resolved ajouterait les autres adresses à celles-ci.
    fn sharing(&self, addresses: &[IpAddr]) -> Option<&String> {
        let declared = self.declared.iter();
        let mut shared = declared
            .filter(|(address, _)| addresses.contains(address))
            .flat_map(|(_, names)| names);
        shared.find(|name| {
            let mut declared = self.declared.iter();
            declared.any(|(address, names)| names.contains(name) && !addresses.contains(address))
        })
    }
}

/// Une ligne de `/etc/hosts`.
fn declared_host(line: &str) -> Option<(IpAddr, Vec<String>)> {
    let mut words = line.split('#').next()?.split_whitespace();
    let address = words.next()?.parse().ok()?;
    Some((address, words.map(str::to_lowercase).collect()))
}

/// Les noms de tous les membres, même quand leurs groupes sont éteints.
pub fn list(config: &Config, store: &Store, network: &Network) -> io::Result<Vec<Name>> {
    let groups = config.groups(store);
    let members = members(&groups);
    let usable = usable(groups, network);
    let reserved = Reserved::read(config)?;
    let resolved = Path::new(RESOLVED_SOCKET).exists();

    let own_devices = config.own_devices.iter();
    let mut names: Vec<Name> = own_devices
        .map(|device| Name {
            member: device.name.clone(),
            device: None,
            own_device: true,
            primary: None,
            host: host_name(&device.name),
            addresses: device
                .addresses
                .iter()
                .filter(|address| network.forbids_own_device(&device.link, address).is_none())
                .copied()
                .collect(),
            problem: None,
            shares_address_with: None,
        })
        .collect();
    for (member, devices) in &members {
        let primary = primary(config, store, &members, member);
        names.push(Name {
            member: member.clone(),
            device: None,
            own_device: false,
            host: host_name(member),
            addresses: primary
                .map(|device| preferred(&devices[device], &usable))
                .unwrap_or_default(),
            problem: (primary.is_none() && !devices.is_empty()).then_some(NameProblem::NoPrimary),
            primary: primary.cloned(),
            shares_address_with: None,
        });
        names.extend(devices.iter().map(|(name, device)| Name {
            member: member.clone(),
            device: Some(name.clone()),
            own_device: false,
            primary: None,
            host: host_name(name),
            addresses: preferred(device, &usable),
            problem: None,
            shares_address_with: None,
        }));
    }

    let mut owners: BTreeMap<String, Vec<NameOwner>> = BTreeMap::new();
    for name in &names {
        if let Some(host) = &name.host {
            owners.entry(host.clone()).or_default().push(owner(name));
        }
    }
    for name in &mut names {
        let own = owner(name);
        let problem = match &name.host {
            None => Some(NameProblem::Unusable),
            // Entre deux noms de Loquet, aucun ne l'emporte : le propriétaire pourrait
            // arriver chez un autre sans le voir.
            //
            // Entre Mes PC et un membre, Mes PC l'emporte. Tailscale peut déjà lui donner
            // ce nom : c'est la même machine.
            Some(host) => reserved
                .owner(host)
                .filter(|owner| !name.own_device || *owner != NameOwner::OwnDevice)
                .or_else(|| {
                    let mut others = owners[host].iter();
                    if name.own_device {
                        let twice = others.filter(|other| **other == own).nth(1);
                        return twice.cloned();
                    }
                    others.find(|other| **other != own).cloned()
                })
                .map(|owner| NameProblem::Taken(host.clone(), owner)),
        };
        let nowhere = name.addresses.is_empty().then_some(NameProblem::NoAddress);
        name.problem = problem.or(name.problem.take()).or(nowhere);
        if name.problem.is_some() {
            name.host = None;
            name.addresses.clear();
        } else if resolved {
            name.shares_address_with = reserved.sharing(&name.addresses).cloned();
        }
    }
    Ok(names)
}

/// Refuse un nouveau nom qui ne peut pas servir. Ceux d'avant restent modifiables : la
/// config NixOS a pu les prendre après coup.
///
/// Garde aussi l'appareil principal quand un autre arrive : le nom d'un membre ne doit
/// pas cesser de marcher, ni mener ailleurs, sans que le propriétaire l'ait voulu.
pub fn check(
    config: &Config,
    before: &Store,
    after: &mut Store,
    change: &Change,
) -> Result<(), Refusal> {
    let (member, device) = match change {
        Change::MemberAdd { member, .. } => (member, None),
        Change::DeviceAdd { member, device, .. } | Change::DeviceAttach { member, device, .. } => {
            (member, Some(device))
        }
        Change::DeviceRename {
            member, new_name, ..
        } => (member, Some(new_name)),
        Change::MemberPrimary { member, .. } if config.primaries.contains_key(member) => {
            return Err(Refusal::PermanentMember(member.clone()));
        }
        _ => return Ok(()),
    };

    let known = members(&config.groups(before));
    if let Change::DeviceAdd { .. } | Change::DeviceAttach { .. } = change
        && let Some(kept) = primary(config, before, &known, member)
    {
        after.set_primary(member.clone(), kept.clone());
    }

    let is_known = known
        .get(member)
        .is_some_and(|devices| device.is_none_or(|device| devices.contains_key(device)));
    if is_known {
        return Ok(());
    }
    let names = list(config, after, &Network::default())
        .map_err(|error| Refusal::SaveFailed(error.to_string()))?;
    let added = names
        .into_iter()
        .find(|name| !name.own_device && name.member == *member && name.device.as_ref() == device);
    match added.and_then(|name| name.problem) {
        Some(problem @ (NameProblem::Unusable | NameProblem::Taken(..))) => Err(
            Refusal::NameUnavailable(device.unwrap_or(member).clone(), problem),
        ),
        _ => Ok(()),
    }
}

/// Fait suivre le fichier des hôtes : ceux de NixOS, puis les noms de Loquet. Pendant un
/// tunnel complet, aussi celui de son serveur : il faut pouvoir le retrouver sans DNS.
pub fn write(
    config: &Config,
    store: &Store,
    network: &Network,
    tunnel: Option<&Tunnel>,
) -> io::Result<()> {
    let mut hosts = fs::read_to_string(&config.hosts)?;
    hosts += "\n# Loquet\n";
    for name in list(config, store, network)? {
        if let Some(host) = &name.host {
            for address in &name.addresses {
                _ = writeln!(hosts, "{address} {host}");
            }
        }
    }
    for (host, address) in tunnel.iter().flat_map(|tunnel| &tunnel.servers) {
        _ = writeln!(hosts, "{address} {host}");
    }
    replace(&hosts)
}

/// Au démarrage et quand la config NixOS change, sans attendre loquetd. Les hôtes de
/// NixOS y sont toujours, même si les groupes limités sont illisibles.
pub fn write_at_boot(config: &Config, store_file: &Path) -> Result<(), Box<dyn Error>> {
    let store = Store::load_or_empty(store_file);
    let network = Network::read(config, &store);
    let tunnel = Tunnel::load()?;
    Ok(write(config, &store, &network, tunnel.as_ref())?)
}

fn replace(hosts: &str) -> io::Result<()> {
    let path = Path::new(HOSTS_FILE);
    if fs::read(path).is_ok_and(|known| known == hosts.as_bytes()) {
        return Ok(());
    }
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary)?;
    file.set_permissions(Permissions::from_mode(0o644))?;
    file.write_all(hosts.as_bytes())?;
    // Un fichier vide après une coupure de courant ferait perdre les hôtes de NixOS.
    file.sync_all()?;
    fs::rename(temporary, path)?;

    if Path::new(RESOLVED_SOCKET).exists() {
        // Sinon, il garde l'ancien fichier jusqu'à 2 s.
        run(
            "systemctl",
            &["reload", "--no-block", "systemd-resolved.service"],
        )?;
    }
    Ok(())
}

/// Le même nom de membre désigne la même personne, dans NixOS comme en ligne de commande.
fn members(groups: &[Group]) -> Members {
    let mut members = Members::new();
    // Ceux de NixOS d'abord : leurs adresses passent avant.
    let (permanent, restricted): (Vec<_>, Vec<_>) =
        groups.iter().cloned().partition(|group| group.permanent);
    for group in permanent.into_iter().chain(restricted) {
        for member in group.members {
            let devices = members.entry(member.name).or_default();
            for device in member.devices {
                match devices.entry(device.name.clone()) {
                    Entry::Vacant(entry) => _ = entry.insert(device),
                    Entry::Occupied(entry) => {
                        let known = entry.into_mut();
                        for address in device.addresses {
                            if !known.addresses.contains(&address) {
                                known.addresses.push(address);
                            }
                        }
                        known.tailscale = known.tailscale.take().or(device.tailscale);
                        known.preferred = known.preferred.or(device.preferred);
                    }
                }
            }
        }
    }
    members
}

/// Celui de NixOS, sinon celui choisi en ligne de commande, sinon le seul.
fn primary<'a>(
    config: &Config,
    store: &Store,
    members: &'a Members,
    member: &str,
) -> Option<&'a String> {
    let devices = members.get(member)?;
    let chosen = [config.primaries.get(member), store.primary(member)];
    let mut chosen = chosen.into_iter().flatten();
    chosen
        .find_map(|device| devices.get_key_value(device))
        .or_else(|| devices.iter().next().filter(|_| devices.len() == 1))
        .map(|(device, _)| device)
}

/// Les adresses auxquelles mène un nom : celles du lien préféré, dans l'ordre du
/// propriétaire. L'autre lien ne le remplace pas quand il est en panne ou désactivé.
fn preferred(device: &Device, usable: &BTreeSet<IpAddr>) -> Vec<IpAddr> {
    if let Some(tailscale) = &device.tailscale
        && (device.preferred == Some(LinkKind::Tailscale) || device.addresses.is_empty())
    {
        return tailscale.addresses.clone();
    }
    let addresses = device.addresses.iter();
    addresses
        .filter(|address| usable.contains(address))
        .copied()
        .collect()
}

/// Les adresses de membres qu'au moins un lien peut prendre.
fn usable(mut groups: Vec<Group>, network: &Network) -> BTreeSet<IpAddr> {
    network.keep_usable(&mut groups);
    let members = groups.into_iter().flat_map(|group| group.members);
    let devices = members.flat_map(|member| member.devices);
    devices.flat_map(|device| device.addresses).collect()
}

fn owner(name: &Name) -> NameOwner {
    match &name.device {
        _ if name.own_device => NameOwner::OwnDevice,
        None => NameOwner::Member(name.member.clone()),
        Some(device) => NameOwner::Device {
            member: name.member.clone(),
            device: device.clone(),
        },
    }
}

/// Le nom d'hôte tiré d'un nom libre : « PC d'Éloïse » devient `pc-d-eloise`. Rien si une
/// lettre n'a pas d'équivalent, ou si un navigateur le lirait comme une adresse.
fn host_name(name: &str) -> Option<String> {
    let mut host = String::new();
    for letter in name.chars().flat_map(char::to_lowercase) {
        match letter {
            'a'..='z' | '0'..='9' => host.push(letter),
            // Les accents écrits à part de leur lettre.
            '\u{300}'..='\u{36f}' => {}
            _ if letter.is_alphanumeric() => host += without_accent(letter)?,
            _ if host.is_empty() || host.ends_with('-') => {}
            _ => host.push('-'),
        }
    }
    host.truncate(host.trim_end_matches('-').len());

    let number = host.strip_prefix("0x").unwrap_or(&host);
    let hexadecimal = number.len() < host.len();
    let is_number = number
        .chars()
        .all(|c| c.is_ascii_digit() || (hexadecimal && c.is_ascii_hexdigit()));
    (!is_number && host.len() <= MAX_LENGTH).then_some(host)
}

fn without_accent(letter: char) -> Option<&'static str> {
    Some(match letter {
        'à'..='å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è'..='ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'ò'..='ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
        'ß' => "ss",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'þ' => "th",
        'ù'..='ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    })
}

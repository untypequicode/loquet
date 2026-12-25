//! `loquet vpn` : mettre le tunnel complet sur un lien, sur un autre, ou l'enlever.
//!
//! Le mot de passe n'est demandé que la première fois, pour un lien importé : n'importe quel
//! programme du compte peut en importer un, et prendrait ainsi tout le trafic. NixOS a déjà
//! demandé les droits root pour les siens.

use std::{
    error::Error,
    io,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

use loquet::{
    protocol::{Connection, FullTunnel, Refusal, Request, Response, SOCKET_PATH, TunnelState},
    wireguard::LINK_PREFIX,
};

use crate::{
    CLIENT_TIMEOUT, Config, Service, imports::is_imported, links, network::Network, polkit::Action,
    read_config, servers, signal_change, store::Store, tunnel, tunnel::Tunnel,
};

/// Le temps qu'un lien arrêté trouve son serveur et démarre.
const STARTS_WITHIN: Duration = Duration::from_secs(8);

/// Le temps que le serveur réponde, avant de dire qu'on l'attend encore.
const ANSWERS_WITHIN: Duration = Duration::from_secs(4);

/// Le temps que loquetd enlève un tunnel quand Loquet s'en va.
const FORGETS_WITHIN: Duration = Duration::from_secs(15);

/// Le temps que le DNS soit réglé, avant de rendre la main sans lui.
const DNS_WITHIN: Duration = Duration::from_secs(5);

pub fn answer(service: &Service, client: &mut Connection, request: &Request) -> io::Result<()> {
    if let Request::VpnOn { link } = request
        && let Err(refusal) = service.approve(client, link)?
    {
        return client.send(&Response::Refused(refusal));
    }
    if service.changes_tunnel.swap(true, Ordering::SeqCst) {
        return client.send(&Response::Refused(Refusal::TunnelBusy));
    }
    let changed = match request {
        Request::VpnOn { link } => service.turn_on(link).map(Some),
        _ => service.turn_off().map(|()| None),
    };
    service.changes_tunnel.store(false, Ordering::SeqCst);
    let response = match changed {
        Ok(Some(link)) => service.wait_for_server(&link),
        Ok(None) => Response::Changed {
            removed: Vec::new(),
            sensitive: Vec::new(),
        },
        Err(refusal) => Response::Refused(refusal),
    };
    client.restart_timeout(CLIENT_TIMEOUT);
    client.send(&response)
}

/// Loquet est retiré du système, ou remplacé par une version sans tunnel complet : rien ne
/// pourrait plus rendre Internet.
pub fn forget(config_file: &Path, store_file: &Path) -> Result<(), Box<dyn Error>> {
    // À l'arrêt du PC aussi, ce service s'arrête. Le blocage doit alors tenir jusqu'au bout.
    let state = Command::new("systemctl")
        .arg("is-system-running")
        .output()?;
    if state.stdout.trim_ascii() == b"stopping" || Tunnel::load()?.is_none() {
        return Ok(());
    }
    // loquetd d'abord, qui sinon le remettrait.
    let asked = UnixStream::connect(SOCKET_PATH).and_then(|stream| {
        let mut service = Connection::new(stream, FORGETS_WITHIN);
        service.send(&Request::VpnOff)?;
        service.receive::<Response>()
    });
    if let Ok(Response::Changed { .. }) = asked {
        return Ok(());
    }
    let config = read_config(config_file)?.with_imported(&Store::load_or_empty(store_file));
    Ok(tunnel::remove(&config)?)
}

/// Le lien de ce nom, s'il a le droit de tout porter. Le préfixe d'un lien importé est
/// facultatif.
fn choose(config: &Config, name: &str) -> Result<String, Refusal> {
    let imported = format!("{LINK_PREFIX}{name}");
    let known = [name, &imported]
        .into_iter()
        .find_map(|name| config.links.get_key_value(name));
    let (link, settings) = known.ok_or_else(|| Refusal::UnknownLink(name.to_owned()))?;
    if !config.full_tunnel {
        return Err(Refusal::NoFullTunnelHere);
    }
    if settings.peers.is_some() {
        Err(Refusal::RelayIsNoTunnel(link.clone()))
    } else if settings.full_tunnel.allow {
        Ok(link.clone())
    } else if is_imported(link) {
        Err(Refusal::NotWholeInternet(link.clone()))
    } else {
        Err(Refusal::FullTunnelNotAllowed(link.clone()))
    }
}

/// Le mot de passe a été donné pour un lien importé, ou NixOS a décidé pour le sien.
fn is_approved(store: &Store, link: &str) -> bool {
    let imported = store.links().get(link);
    !is_imported(link) || imported.is_some_and(|link| link.approved)
}

impl Service {
    /// Demande le mot de passe s'il le faut encore pour ce lien.
    fn approve(&self, client: &mut Connection, name: &str) -> io::Result<Result<(), Refusal>> {
        let store = self.state().store.clone();
        let link = match choose(&self.config(&store), name) {
            Ok(link) if !is_approved(&store, &link) => link,
            Ok(_) => return Ok(Ok(())),
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self.ask_password(client, Action::FullTunnel, &[])? {
            return Ok(Err(refusal));
        }
        let mut state = self.state();
        // Le mot de passe valait pour ce serveur, pas pour un autre du même nom.
        if state.store.links().get(&link) != store.links().get(&link) {
            return Ok(Err(Refusal::ChangedWhileWaiting));
        }
        let mut approved = state.store.clone();
        approved.approve_link(&link);
        if let Err(error) = approved.save(&self.store_file) {
            let error = format!("{}: {error}", self.store_file.display());
            return Ok(Err(Refusal::SaveFailed(error)));
        }
        state.store = approved;
        Ok(Ok(()))
    }

    /// Arrête le suivi du tunnel d'avant : il rend le DNS, et ne dira plus rien d'un lien
    /// qui n'est plus celui du tunnel.
    fn stop_watching(&self) {
        if let Err(error) = tunnel::follow(false) {
            eprintln!("cannot stop following the tunnel: {error}");
        }
        tunnel::wait_for_dns(DNS_WITHIN);
    }

    fn start_watching(&self) {
        if let Err(error) = tunnel::follow(true) {
            eprintln!("cannot follow the tunnel: {error}");
        }
        tunnel::wait_for_dns(DNS_WITHIN);
    }

    fn turn_on(&self, name: &str) -> Result<String, Refusal> {
        let config = self.config(&self.state().store);
        let link = choose(&config, name)?;
        // Avant de bloquer quoi que ce soit : il peut avoir besoin du DNS pour trouver son
        // serveur. Si un tunnel est en place, cette question passe par lui.
        let was_running = links::is_running(&link);
        // Un lien qui devrait tourner reste en marche ensuite, ou continue d'essayer.
        let stop_after = !was_running && !config.links[&link].auto_start;
        if !was_running {
            let started = links::launch(&link);
            if started.is_err() || !links::wait_until_running(&link, STARTS_WITHIN) {
                self.leave(&link, stop_after);
                return Err(Refusal::LinkNotStarted(link));
            }
        }

        let result = self.put_on(&link, stop_after);
        // Aussi après un échec : le tunnel d'avant est alors remis.
        if self.state().tunnel.is_some() {
            servers::look_again(&config);
            self.start_watching();
        }
        if result.is_err() {
            self.leave(&link, stop_after);
        }
        result.map(|()| link)
    }

    /// `link` tourne déjà.
    fn put_on(&self, link: &str, stop_after: bool) -> Result<(), Refusal> {
        if self.state().tunnel.is_some() {
            self.stop_watching();
        }
        let mut state = self.state();
        // Pendant le démarrage, le lien a pu être retiré, ou remplacé par un autre.
        let config = self.config(&state.store);
        let link = choose(&config, link)?;
        if !is_approved(&state.store, &link) {
            return Err(Refusal::ChangedWhileWaiting);
        }
        if !links::is_running(&link) {
            return Err(Refusal::LinkNotStarted(link));
        }
        let before = state.tunnel.clone();
        let network = Network::read(&self.config, &state.store);
        // Garde aussi ceux du tunnel d'avant : pour y revenir, le DNS du nouveau peut manquer.
        let mut servers = before
            .clone()
            .map(|tunnel| tunnel.servers)
            .unwrap_or_default();
        let named = tunnel::named_servers(&config, &network, &link);
        servers.extend(named.map_err(|error| Refusal::TunnelFailed(error.to_string()))?);
        let stop_after = match &before {
            Some(before) if before.link == link => before.stop_after,
            _ => stop_after,
        };
        state.tunnel = Some(Tunnel {
            link: link.clone(),
            stop_after,
            servers,
        });
        if let Err(error) = self.enforce_all(&state, true).and_then(|tunnel| tunnel) {
            eprintln!("cannot turn on the full tunnel: {error}");
            state.tunnel.clone_from(&before);
            let undone = self.enforce_all(&state, before.is_some());
            if let Err(error) = undone.and_then(|tunnel| tunnel) {
                eprintln!("cannot go back to the previous state: {error}");
            }
            return Err(Refusal::TunnelFailed(error.to_string()));
        }
        drop(state);
        signal_change();
        if let Some(before) = before.filter(|before| before.link != link) {
            self.leave(&before.link, before.stop_after);
        }
        Ok(())
    }

    fn turn_off(&self) -> Result<(), Refusal> {
        if self.state().tunnel.is_none() {
            return Err(Refusal::NoTunnel);
        }
        // Rend le DNS avant d'ouvrir le chemin : une question pour celui du tunnel ne doit
        // pas partir à côté.
        self.stop_watching();
        let mut state = self.state();
        let before = state.tunnel.take().ok_or(Refusal::NoTunnel)?;
        if let Err(error) = self.enforce_all(&state, false).and_then(|tunnel| tunnel) {
            eprintln!("cannot turn off the full tunnel: {error}");
            state.tunnel = Some(before);
            drop(state);
            self.start_watching();
            return Err(Refusal::TunnelFailed(error.to_string()));
        }
        servers::look_again(&self.config(&state.store));
        drop(state);
        signal_change();
        self.leave(&before.link, before.stop_after);
        Ok(())
    }

    /// Rend au lien l'état qu'il avait avant de tout porter.
    fn leave(&self, link: &str, stop: bool) {
        let settings = self.config.links.get(link);
        let result = if is_imported(link) {
            // Il suit les ouvertures : `links::update` l'arrête au besoin.
            self.enforce(&self.state())
        } else if settings.is_some_and(|link| link.start_away_from.is_some()) {
            // Le réseau actuel décide : ce PC a pu en changer entre-temps.
            let follow = ["start", "--no-block", "loquet-network.service"];
            links::run("systemctl", &follow).map(drop)
        } else if stop {
            links::stop(link)
        } else {
            Ok(())
        };
        if let Err(error) = result {
            eprintln!("{link}: {error}");
        }
    }

    fn wait_for_server(&self, link: &str) -> Response {
        let start = Instant::now();
        loop {
            let Some(tunnel) = self.full_tunnel().filter(|tunnel| tunnel.link == link) else {
                // Déjà enlevé, ou remplacé.
                return Response::Refused(Refusal::NoTunnel);
            };
            if tunnel.state != TunnelState::Connecting || start.elapsed() > ANSWERS_WITHIN {
                return Response::FullTunnel(tunnel);
            }
            thread::sleep(Duration::from_millis(200));
        }
    }

    pub fn full_tunnel(&self) -> Option<FullTunnel> {
        let state = self.state();
        let tunnel = state.tunnel.as_ref()?;
        let config = self.config(&state.store);
        let link = config.links.get(&tunnel.link);
        let now = tunnel.state(link);
        Some(match link {
            Some(link) => tunnel::describe(&config, &tunnel.link, link, now),
            None => FullTunnel {
                link: tunnel.link.clone(),
                state: now,
                dns: Vec::new(),
                ipv6: false,
                allow_lan: false,
                on_failure: Default::default(),
            },
        })
    }
}

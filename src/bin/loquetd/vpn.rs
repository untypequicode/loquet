//! `loquet vpn` : mettre le tunnel complet sur un lien, sur un autre, ou l'enlever.
//!
//! Aucun mot de passe : le serveur a été choisi à l'import, ou dans la config NixOS.

use std::{
    io,
    sync::{Arc, atomic::Ordering},
    thread,
    time::{Duration, Instant},
};

use loquet::{
    protocol::{Connection, FullTunnel, Refusal, Request, Response, TunnelState},
    wireguard::LINK_PREFIX,
};

use crate::{
    CLIENT_TIMEOUT, Config, Service, imports::is_imported, links, network::Network, report,
    signal_change, tunnel, tunnel::Tunnel,
};

/// Le temps qu'un lien arrêté trouve son serveur et démarre.
const STARTS_WITHIN: Duration = Duration::from_secs(8);

/// Le temps que le serveur réponde, avant de dire qu'on l'attend encore.
const ANSWERS_WITHIN: Duration = Duration::from_secs(4);

/// À part, sans bloquer les autres clients : démarrer un lien peut prendre du temps, et la
/// coupure d'urgence ne doit pas attendre.
pub fn answer(service: &Arc<Service>, mut client: Connection, request: Request) -> io::Result<()> {
    if service.changes_tunnel.swap(true, Ordering::SeqCst) {
        return client.send(&Response::Refused(Refusal::TunnelBusy));
    }
    service.in_background.fetch_add(1, Ordering::SeqCst);
    let service = Arc::clone(service);
    thread::spawn(move || {
        let changed = match &request {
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
        report(client.send(&response));
        service.in_background.fetch_sub(1, Ordering::SeqCst);
    });
    Ok(())
}

/// Le lien de ce nom, s'il a le droit de tout porter. Le préfixe d'un lien importé est
/// facultatif.
fn choose(config: &Config, name: &str) -> Result<String, Refusal> {
    let imported = format!("{LINK_PREFIX}{name}");
    let known = [name, &imported]
        .into_iter()
        .find_map(|name| config.links.get_key_value(name));
    let (link, settings) = known.ok_or_else(|| Refusal::UnknownLink(name.to_owned()))?;
    if settings.full_tunnel.allow {
        Ok(link.clone())
    } else if is_imported(link) {
        Err(Refusal::NotWholeInternet(link.clone()))
    } else {
        Err(Refusal::FullTunnelNotAllowed(link.clone()))
    }
}

impl Service {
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

        let mut state = self.state();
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
            drop(state);
            self.leave(&link, stop_after);
            return Err(Refusal::TunnelFailed(error.to_string()));
        }
        drop(state);
        signal_change();
        if let Some(before) = before.filter(|before| before.link != link) {
            self.leave(&before.link, before.stop_after);
        }
        Ok(link)
    }

    fn turn_off(&self) -> Result<(), Refusal> {
        let mut state = self.state();
        let before = state.tunnel.take().ok_or(Refusal::NoTunnel)?;
        if let Err(error) = self.enforce_all(&state, false).and_then(|tunnel| tunnel) {
            eprintln!("cannot turn off the full tunnel: {error}");
            state.tunnel = Some(before);
            return Err(Refusal::TunnelFailed(error.to_string()));
        }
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

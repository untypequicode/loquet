//! Les liens qui ne tournent que loin d'un réseau connu (`startAwayFrom`).
//!
//! Beaucoup de box ont la même adresse : le réseau n'est reconnu que si sa passerelle a
//! aussi la bonne adresse MAC. Tout se décide quand le réseau change, sans rien demander
//! au programme qui le gère.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, ErrorKind},
    net::IpAddr,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use loquet::protocol::{AwayLink, Place};
use serde::Deserialize;

use crate::{
    Config,
    filter::{self, RUNTIME_DIR, replace_file},
    links::{self, run},
    tunnel::Tunnel,
};

/// Le réseau où le lien ne sert pas.
#[derive(Clone, Deserialize)]
pub struct Home {
    gateway: IpAddr,
    mac: String,
}

/// Une passerelle répond aussitôt, même une box qui refuse le ping.
const ANSWERS_WITHIN: Duration = Duration::from_secs(4);

type Places = BTreeMap<String, Place>;

fn places_file() -> PathBuf {
    Path::new(RUNTIME_DIR).join("away.json")
}

fn known_places() -> io::Result<Places> {
    match fs::read(places_file()) {
        Ok(content) => Ok(serde_json::from_slice(&content)?),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Places::new()),
        Err(error) => Err(error),
    }
}

/// Pour `status`.
pub fn status(config: &Config) -> Vec<AwayLink> {
    let places = known_places().unwrap_or_else(|error| {
        eprintln!("cannot read where this PC is: {error}");
        Places::new()
    });
    let links = config.links.iter();
    links
        .filter(|(_, link)| link.start_away_from.is_some())
        .map(|(name, _)| AwayLink {
            link: name.clone(),
            place: places.get(name).copied(),
            running: links::is_running(name),
        })
        .collect()
}

/// Démarre ou arrête ces liens selon le réseau actuel. Vrai si ce PC a changé de place.
pub fn follow(config: &Config, tunnel: Option<&Tunnel>) -> io::Result<bool> {
    // Jamais de lien sans filtrage : en démarrer un relancerait le pare-feu.
    if config
        .links
        .values()
        .all(|link| link.start_away_from.is_none())
        || !filter::is_loaded()?
    {
        return Ok(false);
    }
    let mut places = Places::new();
    let mut result = Ok(());
    for (name, link) in &config.links {
        let Some(home) = &link.start_away_from else {
            continue;
        };
        let place = match home.place() {
            Ok(place) => place,
            // Dans le doute, le lien reste comme il est.
            Err(error) => {
                result = Err(io::Error::other(format!("{name}: {error}")));
                continue;
            }
        };
        let is_running = links::is_running(name);
        let followed = match place {
            Some(Place::Away) if !is_running => links::launch(name),
            // Il porte alors tout Internet : seul le propriétaire l'arrête.
            Some(Place::Home) if tunnel.is_none_or(|tunnel| tunnel.link != *name) => {
                links::stop(name)
            }
            _ => Ok(()),
        };
        if let Err(error) = followed {
            result = Err(io::Error::other(format!("{name}: {error}")));
        }
        if let Some(place) = place {
            places.insert(name.clone(), place);
        }
    }
    let has_moved = known_places().map_or(true, |known| known != places);
    if has_moved {
        replace_file(&places_file(), &serde_json::to_vec(&places)?)?;
    }
    result.map(|()| has_moved)
}

#[derive(Deserialize)]
struct Route {
    gateway: Option<IpAddr>,
    dev: Option<String>,
}

#[derive(Deserialize)]
struct Neighbor {
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

impl Home {
    /// Rien sans réseau, ou si aucune passerelle ne répond : le prochain changement de
    /// réseau fera redemander.
    fn place(&self) -> io::Result<Option<Place>> {
        let family = if self.gateway.is_ipv6() { "-6" } else { "-4" };
        let shown = run(
            "ip",
            &[family, "-json", "route", "show", "default", "table", "main"],
        )?;
        let routes: Vec<Route> = match shown.stdout.trim_ascii() {
            b"" => Vec::new(),
            shown => serde_json::from_slice(shown)?,
        };
        if routes.is_empty() {
            return Ok(None);
        }
        let mut place = None;
        for route in routes {
            if route.gateway != Some(self.gateway) {
                place = Some(Place::Away);
                continue;
            }
            let Some(interface) = route.dev else { continue };
            // Une carte muette ne dit rien des autres.
            match self.mac_on(&interface)? {
                Some(mac) if mac.eq_ignore_ascii_case(&self.mac) => return Ok(Some(Place::Home)),
                Some(_) => place = Some(Place::Away),
                None => eprintln!("{interface}: the gateway does not answer"),
            }
        }
        Ok(place)
    }

    /// L'adresse MAC de cette passerelle, demandée au réseau. Le noyau peut encore
    /// connaître celle d'une autre box à la même adresse.
    ///
    /// Une seule question, à la seule passerelle : c'est celle que le noyau pose de toute
    /// façon avant de lui parler, donc aucune box n'y est sourde et aucun filtre ne l'arrête.
    fn mac_on(&self, interface: &str) -> io::Result<Option<String>> {
        let gateway = self.gateway.to_string();
        let target = [gateway.as_str(), "dev", interface];
        if let Some(mac) = confirmed(&target)? {
            return Ok(Some(mac));
        }
        // Il peut ne rien connaître.
        _ = run("ip", &[&["neigh", "del"], &target[..]].concat());
        run(
            "ip",
            &[&["neigh", "replace"], &target[..], &["use"]].concat(),
        )?;
        let start = Instant::now();
        while start.elapsed() < ANSWERS_WITHIN {
            thread::sleep(Duration::from_millis(100));
            if let Some(mac) = confirmed(&target)? {
                return Ok(Some(mac));
            }
        }
        Ok(None)
    }
}

/// Seulement si la passerelle vient de répondre.
fn confirmed(target: &[&str]) -> io::Result<Option<String>> {
    let shown = run("ip", &[&["-json", "neigh", "show", "to"], target].concat())?;
    let neighbors: Vec<Neighbor> = match shown.stdout.trim_ascii() {
        b"" => Vec::new(),
        shown => serde_json::from_slice(shown)?,
    };
    let mut neighbors = neighbors.into_iter();
    let neighbor = neighbors.find(|neighbor| {
        let mut states = neighbor.state.iter();
        states.any(|state| state == "REACHABLE" || state == "PERMANENT")
    });
    Ok(neighbor.and_then(|neighbor| neighbor.lladdr))
}

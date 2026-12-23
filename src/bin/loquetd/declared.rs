//! Les groupes et les services déclarés dans NixOS, tels que les écrit
//! `nix/module.nix`.

use std::collections::BTreeMap;

use loquet::protocol::{
    Access, Device, Exclusion, Group, Member, PortRange, Ports, Protocol, Refusal, Service,
    is_valid_service_name,
};
use serde::Deserialize;

use crate::{ports::single, services::Catalog, store::reference};

#[derive(Deserialize)]
pub struct Declared {
    groups: Vec<DeclaredGroup>,
    services: BTreeMap<String, DeclaredService>,
}

#[derive(Deserialize)]
struct DeclaredGroup {
    name: String,
    link: String,
    members: Vec<DeclaredMember>,
    incoming: DeclaredPorts,
    /// Tout si absent.
    outgoing: Option<DeclaredPorts>,
}

#[derive(Deserialize)]
struct DeclaredMember {
    name: String,
    devices: Vec<Device>,
    incoming: DeclaredPorts,
    outgoing: DeclaredPorts,
}

#[derive(Deserialize)]
struct DeclaredService {
    #[serde(flatten)]
    ports: DeclaredPorts,
    /// Absent, le service garde le marqueur de celui de Loquet qu'il remplace.
    sensitive: Option<bool>,
}

#[derive(Deserialize)]
struct DeclaredPorts {
    tcp: Vec<DeclaredRange>,
    udp: Vec<DeclaredRange>,
    #[serde(default)]
    services: Vec<String>,
}

#[derive(Deserialize)]
struct DeclaredRange {
    from: u16,
    to: u16,
    except: Vec<Exclusion>,
}

impl Declared {
    pub fn resolve(self) -> Result<(Vec<Group>, Catalog), String> {
        let catalog = resolve_services(self.services)?;
        let mut groups = Vec::new();
        for group in self.groups {
            let explain = |error| format!("services.loquet.groups.{}: {error}", group.name);
            let outgoing = match &group.outgoing {
                Some(ports) => Access::Only(ports.resolve(&catalog).map_err(explain)?),
                None => Access::All,
            };
            let mut members = Vec::new();
            for member in group.members {
                members.push(Member {
                    name: member.name,
                    devices: member.devices,
                    incoming: member.incoming.resolve(&catalog).map_err(explain)?,
                    outgoing: member.outgoing.resolve(&catalog).map_err(explain)?,
                });
            }
            let mut resolved = Group {
                permanent: true,
                active: true,
                link: Some(group.link),
                openings: Vec::new(),
                members,
                incoming: Access::Only(group.incoming.resolve(&catalog).map_err(explain)?),
                outgoing,
                sensitive: Vec::new(),
                sensitive_permissions: Vec::new(),
                name: group.name,
            };
            catalog.fill(&mut resolved);
            groups.push(resolved);
        }
        Ok((groups, catalog))
    }
}

/// Un service peut en exclure un autre, tant que celui-ci n'exclut lui-même que des
/// ports.
fn resolve_services(declared: BTreeMap<String, DeclaredService>) -> Result<Catalog, String> {
    let builtin = Catalog::builtin();
    let (simple, others): (Vec<_>, Vec<_>) = declared.into_iter().partition(|(_, service)| {
        let mut ranges = service.ports.tcp.iter().chain(&service.ports.udp);
        ranges.all(|range| {
            let mut except = range.except.iter();
            except.all(|exclusion| matches!(exclusion, Exclusion::Ports(_)))
        })
    });

    // Un service de Loquet remplacé ici ne doit pas être exclu avec ses anciens ports.
    let mut catalog = builtin.clone();
    for (name, _) in simple.iter().chain(&others) {
        catalog.forget(name);
    }
    for services in [simple, others] {
        let known = catalog.clone();
        for (name, service) in services {
            let explain = |error| format!("services.loquet.services.{name}: {error}");
            if !is_valid_service_name(&name) {
                return Err(explain("invalid name".to_owned()));
            }
            let Ports { tcp, udp, .. } = service.ports.resolve(&known).map_err(explain)?;
            let inherited = builtin.get(&name).is_some_and(|service| service.sensitive);
            catalog.declare(Service {
                tcp,
                udp,
                sensitive: service.sensitive.unwrap_or(inherited),
                name,
            });
        }
    }
    Ok(catalog)
}

impl DeclaredPorts {
    fn resolve(&self, catalog: &Catalog) -> Result<Ports, String> {
        let explain = |refusal| match refusal {
            Refusal::UnknownService(name) => format!("unknown service \"{name}\""),
            Refusal::NothingLeft => "the exclusions leave no port".to_owned(),
            other => format!("{other:?}"),
        };
        let mut ports = Ports::default();
        for range in &self.tcp {
            let kept = range.resolve(Protocol::Tcp, catalog).map_err(explain)?;
            ports.tcp.extend(kept.tcp);
        }
        for range in &self.udp {
            let kept = range.resolve(Protocol::Udp, catalog).map_err(explain)?;
            ports.udp.extend(kept.udp);
        }
        for name in &self.services {
            if catalog.get(name).is_none() {
                return Err(explain(Refusal::UnknownService(name.clone())));
            }
            ports.services.push(reference(name));
        }
        Ok(ports)
    }
}

impl DeclaredRange {
    fn resolve(&self, protocol: Protocol, catalog: &Catalog) -> Result<Ports, Refusal> {
        let range = PortRange {
            from: self.from,
            to: self.to,
        };
        catalog.exclude(&single(protocol, &range), &self.except)
    }
}

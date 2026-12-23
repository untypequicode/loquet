//! Le catalogue : les services fournis avec Loquet, ceux de NixOS et ceux ajoutés par
//! le propriétaire.

use std::collections::{BTreeMap, BTreeSet};

use loquet::protocol::{
    Access, CatalogEntry, Exclusion, Group, Origin, Permission, PortRange, Ports, Refusal, Service,
    Target,
};

use crate::{
    ports::{common, flat, is_empty, single, without},
    store::reference,
};

const SENSITIVE: bool = true;

type Ranges = &'static [(u16, u16)];

/// Nom, ports TCP, ports UDP, sensible.
const BUILTIN: [(&str, Ranges, Ranges, bool); 13] = [
    ("API Docker", &[(2375, 2376)], &[], SENSITIVE),
    // RDP, puis VNC.
    (
        "Bureau à distance",
        &[(3389, 3389), (5900, 5909)],
        &[(3389, 3389)],
        SENSITIVE,
    ),
    // Java, puis Bedrock.
    ("Minecraft", &[(25565, 25565)], &[(19132, 19132)], false),
    ("MongoDB", &[(27017, 27019)], &[], SENSITIVE),
    ("MySQL", &[(3306, 3306), (33060, 33060)], &[], SENSITIVE),
    (
        "NFS",
        &[(111, 111), (2049, 2049)],
        &[(111, 111), (2049, 2049)],
        SENSITIVE,
    ),
    ("PostgreSQL", &[(5432, 5432)], &[], SENSITIVE),
    ("Redis", &[(6379, 6379)], &[], SENSITIVE),
    ("SMB", &[(139, 139), (445, 445)], &[(137, 138)], SENSITIVE),
    ("SSH", &[(22, 22)], &[], SENSITIVE),
    // Autour de MySQL, du bureau à distance et de T3 Code.
    (
        "Site de dev",
        &[
            (3000, 3305),
            (3307, 3388),
            (3390, 3772),
            (3774, 3999),
            (5173, 5173),
            (8000, 8000),
            (8080, 8080),
        ],
        &[],
        false,
    ),
    ("Site web", &[(80, 80), (443, 443)], &[(443, 443)], false),
    ("T3 Code", &[(3773, 3773)], &[], SENSITIVE),
];

#[derive(Clone, Default)]
pub struct Catalog {
    services: BTreeMap<String, Service>,
    in_nixos: BTreeSet<String>,
}

impl Catalog {
    pub fn builtin() -> Self {
        let ranges = |ranges: Ranges| {
            ranges
                .iter()
                .map(|&(from, to)| PortRange { from, to })
                .collect()
        };
        let services = BUILTIN.into_iter().map(|(name, tcp, udp, sensitive)| {
            let service = Service {
                name: name.to_owned(),
                tcp: ranges(tcp),
                udp: ranges(udp),
                sensitive,
            };
            (name.to_owned(), service)
        });
        Self {
            services: services.collect(),
            in_nixos: BTreeSet::new(),
        }
    }

    pub fn forget(&mut self, name: &str) {
        self.services.remove(name);
    }

    /// Un service de NixOS remplace celui de Loquet qui a le même nom.
    pub fn declare(&mut self, service: Service) {
        self.in_nixos.insert(service.name.clone());
        self.services.insert(service.name.clone(), service);
    }

    /// Ajoute les services et les marqueurs du propriétaire. NixOS et Loquet gardent
    /// leurs noms.
    pub fn with_owner(
        &self,
        services: &BTreeMap<String, Service>,
        markers: &BTreeMap<String, bool>,
    ) -> Self {
        let mut catalog = self.clone();
        for (name, sensitive) in markers {
            if !catalog.in_nixos.contains(name)
                && let Some(service) = catalog.services.get_mut(name)
            {
                service.sensitive = *sensitive;
            }
        }
        for (name, service) in services {
            let entry = catalog.services.entry(name.clone());
            entry.or_insert_with(|| service.clone());
        }
        catalog
    }

    pub fn all(&self) -> impl Iterator<Item = &Service> {
        self.services.values()
    }

    pub fn get(&self, name: &str) -> Option<&Service> {
        self.services.get(name)
    }

    /// Chaque service et d'où il vient, à partir du même catalogue sans ceux du
    /// propriétaire.
    pub fn entries(&self, fixed: &Self) -> Vec<CatalogEntry> {
        let entry = |service: &Service| CatalogEntry {
            origin: if self.in_nixos.contains(&service.name) {
                Origin::Nixos
            } else if fixed.get(&service.name).is_some() {
                Origin::Builtin
            } else {
                Origin::Owner
            },
            service: service.clone(),
        };
        self.all().map(entry).collect()
    }

    /// Aucun si le service n'existe pas.
    pub fn ports(&self, name: &str) -> Ports {
        self.get(name).map(ports_of).unwrap_or_default()
    }

    pub fn check_not_in_nixos(&self, name: &str) -> Result<(), Refusal> {
        if self.in_nixos.contains(name) {
            return Err(Refusal::PermanentService(name.to_owned()));
        }
        Ok(())
    }

    pub fn check_not_fixed(&self, name: &str) -> Result<(), Refusal> {
        self.check_not_in_nixos(name)?;
        if self.services.contains_key(name) {
            return Err(Refusal::BuiltinService(name.to_owned()));
        }
        Ok(())
    }

    /// Ce que désigne une autorisation, exclusions retirées.
    pub fn select(&self, permission: &Permission) -> Result<Ports, Refusal> {
        match &permission.target {
            Target::All => Ok(Ports::default()),
            Target::Ports(protocol, range) => {
                self.exclude(&single(*protocol, range), &permission.except)
            }
            Target::Service(name) if self.get(name).is_some() => Ok(Ports {
                services: vec![reference(name)],
                ..Ports::default()
            }),
            Target::Service(name) => Err(Refusal::UnknownService(name.clone())),
        }
    }

    pub fn exclude(&self, ports: &Ports, except: &[Exclusion]) -> Result<Ports, Refusal> {
        let mut left = flat(ports);
        for exclusion in except {
            let hole = match exclusion {
                Exclusion::Ports(range) => Ports {
                    tcp: vec![range.clone()],
                    udp: vec![range.clone()],
                    services: Vec::new(),
                },
                Exclusion::Service(name) if self.get(name).is_some() => self.ports(name),
                Exclusion::Service(name) => return Err(Refusal::UnknownService(name.clone())),
            };
            left = without(&left, &hole);
        }
        if is_empty(&left) {
            return Err(Refusal::NothingLeft);
        }
        Ok(left)
    }

    /// Donne leurs ports actuels aux services du groupe. Un service disparu n'en a
    /// aucun, et ne laisse donc rien passer.
    pub fn fill(&self, group: &mut Group) {
        for access in [&mut group.incoming, &mut group.outgoing] {
            if let Access::Only(ports) = access {
                self.fill_ports(ports);
            }
        }
        for member in &mut group.members {
            self.fill_ports(&mut member.incoming);
            self.fill_ports(&mut member.outgoing);
        }
    }

    pub fn fill_ports(&self, ports: &mut Ports) {
        for service in &mut ports.services {
            *service = self
                .get(&service.name)
                .cloned()
                .unwrap_or_else(|| reference(&service.name));
        }
    }

    /// Les ports d'au moins un service sensible, quel que soit le nom sous lequel on
    /// les ouvre.
    pub fn sensitive_ports(&self) -> Ports {
        let services = self.all().filter(|service| service.sensitive);
        flat(&Ports {
            services: services.cloned().collect(),
            ..Ports::default()
        })
    }

    /// Les services sensibles qui ont un port en commun avec ceux-ci.
    pub fn sensitive_names(&self, ports: &Ports) -> Vec<String> {
        self.all()
            .filter(|service| service.sensitive && !is_empty(&common(&ports_of(service), ports)))
            .map(|service| service.name.clone())
            .collect()
    }
}

fn ports_of(service: &Service) -> Ports {
    flat(&Ports {
        services: vec![service.clone()],
        ..Ports::default()
    })
}

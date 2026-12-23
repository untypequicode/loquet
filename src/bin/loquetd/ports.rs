//! Les calculs sur des ensembles de ports. Les services y comptent pour leurs ports.

use loquet::protocol::{PortRange, Ports, Protocol};

/// Les mêmes ports, sans nom de service.
pub fn flat(ports: &Ports) -> Ports {
    let mut all = Ports {
        tcp: ports.tcp.clone(),
        udp: ports.udp.clone(),
        services: Vec::new(),
    };
    for service in &ports.services {
        all.tcp.extend_from_slice(&service.tcp);
        all.udp.extend_from_slice(&service.udp);
    }
    all
}

pub fn single(protocol: Protocol, range: &PortRange) -> Ports {
    let mut ports = Ports::default();
    match protocol {
        Protocol::Tcp => ports.tcp.push(range.clone()),
        Protocol::Udp => ports.udp.push(range.clone()),
    }
    ports
}

pub fn is_empty(ports: &Ports) -> bool {
    let ports = flat(ports);
    ports.tcp.is_empty() && ports.udp.is_empty()
}

pub fn without(ports: &Ports, holes: &Ports) -> Ports {
    let (ports, holes) = (flat(ports), flat(holes));
    Ports {
        tcp: subtract(ports.tcp, &holes.tcp),
        udp: subtract(ports.udp, &holes.udp),
        services: Vec::new(),
    }
}

pub fn common(a: &Ports, b: &Ports) -> Ports {
    without(a, &without(a, b))
}

fn subtract(mut ranges: Vec<PortRange>, holes: &[PortRange]) -> Vec<PortRange> {
    for hole in holes {
        ranges = ranges
            .into_iter()
            .flat_map(|range| {
                if !range.overlaps(hole) {
                    return vec![range];
                }
                let mut left = Vec::new();
                if range.from < hole.from {
                    left.push(PortRange {
                        from: range.from,
                        to: hole.from - 1,
                    });
                }
                if hole.to < range.to {
                    left.push(PortRange {
                        from: hole.to + 1,
                        to: range.to,
                    });
                }
                left
            })
            .collect();
    }
    ranges
}

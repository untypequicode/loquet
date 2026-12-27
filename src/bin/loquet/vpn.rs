//! Le tunnel complet et les liens démarrés loin d'un réseau connu, en texte.

use loquet::protocol::{AwayLink, FullTunnel, LinkInfo, Place, TunnelState};

use crate::{join, messages::Messages};

pub fn state(state: TunnelState, messages: &Messages) -> &'static str {
    match state {
        TunnelState::Off => messages.tunnel_off,
        TunnelState::Connecting => messages.tunnel_connecting,
        TunnelState::Active => messages.tunnel_active,
        TunnelState::Blocked => messages.tunnel_blocked,
        TunnelState::Direct => messages.tunnel_direct,
    }
}

/// En un mot, là où la place manque.
pub fn short_state(state: TunnelState, messages: &Messages) -> &'static str {
    let texts = &messages.tray;
    match state {
        TunnelState::Off => messages.tunnel_off,
        TunnelState::Connecting => texts.tunnel_connecting,
        TunnelState::Active => texts.tunnel_active,
        TunnelState::Blocked => texts.tunnel_blocked,
        TunnelState::Direct => texts.tunnel_direct,
    }
}

/// Ce que `vpn on` et `status` affichent.
pub fn describe(tunnel: &FullTunnel, messages: &Messages) -> String {
    let mut lines = vec![format!("{} ({})", messages.full_tunnel, tunnel.link)];
    lines.push(state(tunnel.state, messages).to_owned());
    lines.extend(details(tunnel, messages));
    lines.join("\n  ")
}

/// Le DNS, l'IPv6 et le réseau local pendant ce tunnel.
pub fn details(tunnel: &FullTunnel, messages: &Messages) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(if tunnel.dns.is_empty() {
        messages.tunnel_system_dns.to_owned()
    } else {
        messages.tunnel_dns.replace("{}", &join(&tunnel.dns))
    });
    if !tunnel.ipv6 {
        lines.push(messages.tunnel_no_ipv6.to_owned());
    }
    let lan = if tunnel.allow_lan {
        messages.tunnel_lan
    } else {
        messages.tunnel_no_lan
    };
    lines.push(lan.to_owned());
    lines
}

fn usable(links: &[LinkInfo]) -> Vec<(&LinkInfo, &FullTunnel)> {
    let links = links.iter();
    links
        .filter_map(|link| Some((link, link.full_tunnel.as_ref()?)))
        .collect()
}

/// `lq-maison (box.example:51820) : éteint`
pub fn describe_links(links: &[LinkInfo], messages: &Messages) -> String {
    let links = usable(links);
    if links.is_empty() {
        return messages.no_tunnel_links.to_owned();
    }
    let lines: Vec<String> = links
        .iter()
        .map(|(link, tunnel)| {
            let state = state(tunnel.state, messages);
            format!("{} ({}): {state}", link.name, link.end())
        })
        .collect();
    lines.join("\n")
}

pub fn to_json(links: &[LinkInfo]) -> String {
    let links = usable(links).into_iter();
    let links = links.map(|(link, _)| LinkInfo {
        server_key: None,
        ..link.clone()
    });
    let links: Vec<LinkInfo> = links.collect();
    serde_json::to_string(&links).expect("a list of links is always valid JSON")
}

pub fn describe_away(links: &[AwayLink], messages: &Messages) -> String {
    let mut lines = vec![messages.away_links.to_owned()];
    let links = links.iter();
    lines.extend(links.map(|away| format!("{}: {}", away.link, away_state(away, messages))));
    lines.join("\n  ")
}

/// « en marche, ailleurs »
pub fn away_state(away: &AwayLink, messages: &Messages) -> String {
    let place = match away.place {
        Some(Place::Home) => messages.at_home,
        Some(Place::Away) => messages.away,
        None => messages.no_network,
    };
    let state = if away.running {
        messages.running
    } else {
        messages.stopped
    };
    format!("{state}, {place}")
}

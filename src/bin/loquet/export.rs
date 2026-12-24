//! Un groupe limité, écrit en code Nix pour `services.loquet`, comme le formaterait
//! `nixfmt`.

use std::net::IpAddr;

use loquet::protocol::{Access, Export, ImportedLink, Member, PortRange, Ports, Service};

use crate::messages::Messages;

/// La largeur de ligne de `nixfmt`.
const MAX_WIDTH: usize = 100;

/// Les mots qui ne peuvent pas être un nom d'attribut sans guillemets.
const KEYWORDS: [&str; 10] = [
    "assert", "else", "if", "in", "inherit", "let", "or", "rec", "then", "with",
];

enum Value {
    Text(String),
    Number(String),
    True,
    List(Vec<Value>),
    Set(Vec<Attribute>),
}

struct Attribute {
    /// Sur les lignes qui précèdent.
    comment: Option<String>,
    name: String,
    value: Value,
}

fn attribute(name: &str, value: Value) -> Attribute {
    Attribute {
        comment: None,
        name: name.to_owned(),
        value,
    }
}

/// Ce que le propriétaire doit savoir avant de rendre ce groupe permanent.
pub fn warnings(export: &Export, messages: &Messages) -> Vec<String> {
    let mut warnings = Vec::new();
    if export.declared_twice {
        let name = &export.group.name;
        warnings.push(messages.export_declared_twice.replace("{}", name));
    }
    if let Some(imported) = &export.imported {
        let template = messages.export_imported;
        let warning = template.replace("{old}", &imported.name);
        warnings.push(warning.replace("{new}", &export.link));
    }
    let texts = |addresses: &[IpAddr]| addresses.iter().map(ToString::to_string).collect();
    let addresses: Vec<String> = texts(&export.unreachable);
    let without_key: Vec<String> = texts(&export.without_key);
    for (template, items) in [
        (messages.export_sensitive, &export.group.sensitive),
        (messages.export_unreachable, &addresses),
        (messages.export_without_key, &without_key),
        (messages.export_lost_services, &export.lost_services),
        (messages.export_without_tailscale, &export.without_tailscale),
    ] {
        if !items.is_empty() {
            warnings.push(template.replace("{}", &items.join(", ")));
        }
    }
    warnings
}

/// Un module NixOS complet, à importer.
pub fn to_nix(export: &Export, warnings: &[String], messages: &Messages) -> String {
    let mut text = String::new();
    let header = messages.export_header.replace("{}", &export.group.name);
    for (index, paragraph) in [&header].into_iter().chain(warnings).enumerate() {
        if index > 0 {
            text += "#\n";
        }
        write_comment(paragraph, "", &mut text);
    }

    let mut settings = Vec::new();
    if let Some(imported) = &export.imported {
        let link = link(&export.link, imported, messages);
        settings.push(attribute("links", Value::Set(vec![link])));
    }
    if !export.services.is_empty() {
        let services = export.services.iter().map(service).collect();
        settings.push(attribute("services", Value::Set(services)));
    }
    let group = attribute(&export.group.name, group(export));
    settings.push(attribute("groups", Value::Set(vec![group])));
    let loquet = attribute("loquet", Value::Set(settings));
    let module = Value::Set(vec![attribute("services", Value::Set(vec![loquet]))]);
    write_value(&module, 0, &mut text);
    text
}

fn link(name: &str, link: &ImportedLink, messages: &Messages) -> Attribute {
    // Là où agenix met les siens. Tant que le fichier manque, le lien ne démarre pas.
    let secret = |option: &str, comment: &str, file: String| Attribute {
        comment: Some(comment.replace("{}", &file)),
        name: option.to_owned(),
        value: Value::Text(format!("/run/agenix/{file}")),
    };
    let addresses = link.addresses.iter();
    let addresses = addresses.map(|address| Value::Text(address.to_string()));
    let mut attributes = vec![
        attribute("addresses", Value::List(addresses.collect())),
        secret(
            "privateKeyFile",
            messages.export_private_key,
            name.to_owned(),
        ),
    ];
    if let Some(mtu) = link.mtu {
        attributes.push(attribute("mtu", Value::Number(mtu.to_string())));
    }
    let mut server = vec![
        attribute("publicKey", Value::Text(link.server_key.to_string())),
        attribute("endpoint", Value::Text(link.endpoint.to_string())),
    ];
    if link.has_preshared_key {
        server.push(secret(
            "presharedKeyFile",
            messages.export_preshared_key,
            format!("{name}-psk"),
        ));
    }
    attributes.push(attribute("server", Value::Set(server)));
    if link.full_tunnel {
        let mut tunnel = vec![attribute("allow", Value::True)];
        if !link.dns.is_empty() {
            let dns = link
                .dns
                .iter()
                .map(|server| Value::Text(server.to_string()));
            tunnel.push(attribute("dns", Value::List(dns.collect())));
        }
        attributes.push(attribute("fullTunnel", Value::Set(tunnel)));
    }
    attribute(name, Value::Set(attributes))
}

fn service(service: &Service) -> Attribute {
    let mut attributes = ranges(&service.tcp, &service.udp);
    if service.sensitive {
        attributes.push(attribute("sensitive", Value::True));
    }
    attribute(&service.name, Value::Set(attributes))
}

fn group(export: &Export) -> Value {
    let group = &export.group;
    let mut attributes = vec![attribute("link", Value::Text(export.link.clone()))];
    if !group.members.is_empty() {
        let members = group.members.iter();
        let members = members.map(|m| member(m, export)).collect();
        attributes.push(attribute("members", Value::Set(members)));
    }
    if let Access::Only(ports) = &group.incoming {
        attributes.extend(permissions("incoming", ports));
    }
    // Sans cette option, tout est permis : « rien » doit être écrit.
    if let Access::Only(ports) = &group.outgoing {
        let outgoing = permissions("outgoing", ports);
        attributes.push(outgoing.unwrap_or_else(|| attribute("outgoing", Value::Set(Vec::new()))));
    }
    Value::Set(attributes)
}

fn member(member: &Member, export: &Export) -> Attribute {
    let mut attributes = Vec::new();
    if !member.devices.is_empty() {
        let devices = member.devices.iter().map(|device| {
            let addresses = device.addresses.iter();
            let addresses = addresses.map(|address| Value::Text(address.to_string()));
            let mut attributes = vec![attribute("addresses", Value::List(addresses.collect()))];
            let mut addresses = device.addresses.iter();
            let key = addresses.find_map(|address| export.public_keys.get(address));
            let key = key.map(|key| Value::Text(key.to_string()));
            attributes.extend(key.map(|key| attribute("publicKey", key)));
            attribute(&device.name, Value::Set(attributes))
        });
        attributes.push(attribute("devices", Value::Set(devices.collect())));
    }
    let primary = export.primaries.get(&member.name);
    let primary = primary.map(|device| Value::Text(device.clone()));
    attributes.extend(primary.map(|device| attribute("primaryDevice", device)));
    attributes.extend(permissions("incoming", &member.incoming));
    attributes.extend(permissions("outgoing", &member.outgoing));
    attribute(&member.name, Value::Set(attributes))
}

/// Rien s'il n'y a aucune autorisation.
fn permissions(name: &str, ports: &Ports) -> Option<Attribute> {
    let mut attributes = ranges(&ports.tcp, &ports.udp);
    if !ports.services.is_empty() {
        let names = ports.services.iter();
        let names = names.map(|service| Value::Text(service.name.clone()));
        attributes.push(attribute("services", Value::List(names.collect())));
    }
    (!attributes.is_empty()).then(|| attribute(name, Value::Set(attributes)))
}

fn ranges(tcp: &[PortRange], udp: &[PortRange]) -> Vec<Attribute> {
    [("tcp", tcp), ("udp", udp)]
        .into_iter()
        .filter(|(_, ranges)| !ranges.is_empty())
        .map(|(protocol, ranges)| {
            let ranges = ranges.iter().map(|range| {
                if range.from == range.to {
                    return Value::Number(range.from.to_string());
                }
                Value::Set(vec![
                    attribute("from", Value::Number(range.from.to_string())),
                    attribute("to", Value::Number(range.to.to_string())),
                ])
            });
            attribute(protocol, Value::List(ranges.collect()))
        })
        .collect()
}

/// Écrit la valeur sans retour à la ligne final. `depth` : le nombre d'espaces au début
/// de la ligne en cours.
fn write_value(value: &Value, depth: usize, text: &mut String) {
    let indent = " ".repeat(depth + 2);
    match value {
        Value::Text(content) => *text += &quoted(content),
        Value::Number(number) => *text += number,
        Value::True => *text += "true",
        Value::List(items) => {
            // `nixfmt` ne garde sur une ligne qu'une liste d'un seul élément simple.
            if let [item @ (Value::Text(_) | Value::Number(_))] = items.as_slice() {
                let mut line = String::from("[ ");
                write_value(item, depth, &mut line);
                line += " ]";
                let start = text.rfind('\n').map_or(0, |end| end + 1);
                // Et le point-virgule.
                if text[start..].chars().count() + line.chars().count() < MAX_WIDTH {
                    *text += &line;
                    return;
                }
            }
            *text += "[\n";
            for item in items {
                *text += &indent;
                write_value(item, depth + 2, text);
                *text += "\n";
            }
            *text += &format!("{}]", " ".repeat(depth));
        }
        Value::Set(attributes) if attributes.is_empty() => *text += "{ }",
        Value::Set(attributes) => {
            *text += "{\n";
            for attribute in attributes {
                write_attribute(attribute, depth + 2, text);
            }
            *text += &format!("{}}}", " ".repeat(depth));
        }
    }
}

/// `a.b.c = …;` plutôt que des ensembles d'un seul attribut.
fn write_attribute(mut attribute: &Attribute, depth: usize, text: &mut String) {
    let indent = " ".repeat(depth);
    let mut path = String::new();
    loop {
        if let Some(comment) = &attribute.comment {
            write_comment(comment, &indent, text);
        }
        path += &attribute_name(&attribute.name);
        match &attribute.value {
            Value::Set(attributes) if attributes.len() == 1 => attribute = &attributes[0],
            _ => break,
        }
        path += ".";
    }
    *text += &format!("{indent}{path} = ");
    write_value(&attribute.value, depth, text);
    *text += ";\n";
}

fn write_comment(comment: &str, indent: &str, text: &mut String) {
    let mut line = format!("{indent}#");
    let empty = line.len();
    // Un guillemet reste collé au texte qu'il entoure.
    let comment = comment.replace("« ", "«\0").replace(" »", "\0»");
    for word in comment.split(' ') {
        if line.len() > empty && line.chars().count() + 1 + word.chars().count() > MAX_WIDTH {
            *text += &line;
            *text += "\n";
            line.truncate(empty);
        }
        line += " ";
        line += &word.replace('\0', " ");
    }
    *text += &line;
    *text += "\n";
}

fn attribute_name(name: &str) -> String {
    let is_identifier = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-'".contains(c))
        && !KEYWORDS.contains(&name);
    if is_identifier {
        name.to_owned()
    } else {
        quoted(name)
    }
}

/// Aucun nom ne contient de caractère de contrôle : voir `is_valid_name`.
fn quoted(content: &str) -> String {
    let content = content
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "\\${");
    format!("\"{content}\"")
}

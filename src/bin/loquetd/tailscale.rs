//! La lecture de l'état de `tailscaled`, par son socket local.

use std::{
    collections::HashMap,
    io::{self, BufRead, BufReader, Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

use loquet::protocol::{Device, is_valid_name};
use serde::Deserialize;

use crate::own_devices::OwnDevices;

const SOCKET: &str = "/run/tailscale/tailscaled.sock";

const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// `NotifyNoPrivateKeys | NotifyPeerChanges | NotifyPeerPatches` : les appareils
/// ajoutés, modifiés ou retirés, mais pas les mesures envoyées toutes les 2 s.
const CHANGES: &str = "/localapi/v0/watch-ipn-bus?mask=36880";

/// Plusieurs changements qui se suivent d'aussi près n'en font qu'un.
const BURST_GAP: Duration = Duration::from_millis(200);
const MAX_BURST: Duration = Duration::from_secs(2);

/// Les noms sont ceux de `ipnstate.Status`, dans le code de Tailscale.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    backend_state: String,
    #[serde(rename = "Self")]
    pc: Option<Node>,
    peer: Option<HashMap<String, Node>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Node {
    #[serde(rename = "UserID")]
    user_id: i64,
    /// Le compte qui partage l'appareil, s'il n'en est pas le propriétaire.
    #[serde(rename = "AltSharerUserID", default)]
    sharer_id: i64,
    /// Vrai pour l'appareil d'un compte avec qui l'un des nôtres est partagé.
    #[serde(default)]
    sharee_node: bool,
    tags: Option<Vec<String>>,
    #[serde(rename = "TailscaleIPs")]
    addresses: Option<Vec<IpAddr>>,
    #[serde(rename = "DNSName")]
    dns_name: String,
}

/// Les appareils du compte de ce PC. Rien si `tailscaled` ne les connaît pas encore,
/// ou plus : la dernière liste reste alors valable.
pub fn own_devices() -> io::Result<Option<OwnDevices>> {
    let mut content = Vec::new();
    request("/localapi/v0/status")?.read_to_end(&mut content)?;
    Ok(select(serde_json::from_slice(&content)?))
}

fn select(status: Status) -> Option<OwnDevices> {
    let pc = status.pc.filter(|_| status.backend_state == "Running")?;
    let addresses = pc.addresses.clone().filter(|own| !own.is_empty())?;
    if pc.user_id == 0 {
        return None;
    }
    let mut devices: Vec<Device> = status
        .peer
        .unwrap_or_default()
        .into_values()
        .filter(|peer| peer.is_same_account(&pc))
        .filter_map(Node::into_device)
        .collect();
    devices.sort_by(|a, b| (&a.name, &a.addresses).cmp(&(&b.name, &b.addresses)));
    Some(OwnDevices {
        pc: addresses,
        devices,
    })
}

impl Node {
    fn is_same_account(&self, pc: &Self) -> bool {
        self.user_id == pc.user_id
            && self.sharer_id == 0
            && !self.sharee_node
            // Un appareil étiqueté n'est plus à un compte, et tous ont alors le même
            // numéro de compte : seules les mêmes étiquettes désignent les nôtres.
            && self.sorted_tags() == pc.sorted_tags()
    }

    fn sorted_tags(&self) -> Vec<&String> {
        let mut tags: Vec<_> = self.tags.iter().flatten().collect();
        tags.sort();
        tags
    }

    fn into_device(self) -> Option<Device> {
        let addresses = self.addresses.unwrap_or_default();
        let name = self.dns_name.split('.').next().unwrap_or_default();
        let name = if is_valid_name(name) {
            name.to_owned()
        } else {
            addresses.first()?.to_string()
        };
        (!addresses.is_empty()).then_some(Device { name, addresses })
    }
}

/// Dit quand les appareils ont pu changer.
pub struct Changes(BufReader<UnixStream>);

impl Changes {
    pub fn subscribe() -> io::Result<Self> {
        request(CHANGES).map(Self)
    }

    /// Attend un changement, aussi longtemps qu'il faut. Une erreur si `tailscaled`
    /// ne répond plus.
    pub fn wait(&mut self) -> io::Result<()> {
        self.skip(None)?;
        let start = Instant::now();
        while start.elapsed() < MAX_BURST {
            match self.skip(Some(BURST_GAP)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                result => result?,
            }
        }
        Ok(())
    }

    /// Le contenu est inutile : la liste est relue en entier.
    fn skip(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.get_ref().set_read_timeout(timeout)?;
        let length = self.0.fill_buf()?.len();
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.0.consume(length);
        Ok(())
    }
}

/// Le corps de la réponse, qui suit les en-têtes. En HTTP/1.0, il n'est pas découpé
/// et finit avec la connexion.
fn request(path: &str) -> io::Result<BufReader<UnixStream>> {
    let mut stream = UnixStream::connect(SOCKET)
        .map_err(|error| io::Error::new(error.kind(), format!("{SOCKET}: {error}")))?;
    stream.set_read_timeout(Some(ANSWER_TIMEOUT))?;
    stream.set_write_timeout(Some(ANSWER_TIMEOUT))?;
    write!(
        stream,
        "GET {path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"
    )?;

    let mut answer = BufReader::new(stream);
    let mut first_line = String::new();
    answer.read_line(&mut first_line)?;
    if first_line.split(' ').nth(1) != Some("200") {
        let line = first_line.trim();
        return Err(io::Error::other(format!("tailscaled answered: {line}")));
    }
    let mut header = String::new();
    while answer.read_line(&mut header)? > 2 {
        header.clear();
    }
    Ok(answer)
}

//! Ce que le relais garde dans son dossier : sa clé, les paires permises, et où étaient les
//! PC. Aucune clé privée d'un PC n'y passe jamais.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write as _},
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use loquet_control::Key;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{relay::Memory, state::State};

pub struct Store {
    directory: PathBuf,
    /// Gardé tant que le relais tourne : deux relais ne partagent pas un dossier.
    _lock: File,
}

/// [`Memory`], avec des heures qui valent encore après un redémarrage.
#[derive(Serialize, Deserialize)]
struct Saved {
    addresses: Vec<(Key, SocketAddr)>,
    routes: Vec<(Key, u32, Key, u64)>,
}

impl Store {
    pub fn open(directory: &Path) -> io::Result<Self> {
        let lock = File::create(directory.join("lock"))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::other("another relay is running"),
            TryLockError::Error(error) => error,
        })?;
        Ok(Self {
            directory: directory.to_owned(),
            _lock: lock,
        })
    }

    /// La clé privée du relais, créée au premier démarrage. Une clé illisible n'est jamais
    /// remplacée : tous les PC connaissent la sienne.
    pub fn private_key(&self) -> io::Result<[u8; 32]> {
        let path = self.directory.join("private.key");
        match fs::read_to_string(&path) {
            Ok(text) => {
                let key = STANDARD.decode(text.trim()).ok();
                let key = key.and_then(|key| key.try_into().ok());
                key.ok_or_else(|| io::Error::other("private.key is not a WireGuard key"))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut key = [0; 32];
                getrandom::getrandom(&mut key).map_err(|e| io::Error::other(e.to_string()))?;
                // Comme `wg genkey`.
                key[0] &= 248;
                key[31] = (key[31] & 127) | 64;
                let text = STANDARD.encode(key) + "\n";
                self.replace("private.key", text.as_bytes(), true)?;
                Ok(key)
            }
            Err(error) => Err(error),
        }
    }

    pub fn state(&self) -> io::Result<State> {
        Ok(self.read("state.json")?.unwrap_or_default())
    }

    pub fn save(&self, state: &State) -> io::Result<()> {
        self.replace("state.json", &serde_json::to_vec(state)?, true)
    }

    /// Sans elle, les PC reviennent d'eux-mêmes, mais plus tard.
    pub fn memory(&self) -> Memory {
        let saved = self.read("memory.json").unwrap_or_else(|error| {
            eprintln!("memory.json: {error}");
            None
        });
        let Some(Saved { addresses, routes }) = saved else {
            return Memory {
                addresses: Vec::new(),
                routes: Vec::new(),
            };
        };
        let now = unix_time();
        let routes = routes.into_iter().filter_map(|(from, index, to, until)| {
            let left = until.checked_sub(now)?;
            Some((from, index, to, Duration::from_secs(left)))
        });
        Memory {
            addresses,
            routes: routes.collect(),
        }
    }

    pub fn save_memory(&self, memory: Memory) -> io::Result<()> {
        let now = unix_time();
        let routes = memory.routes.into_iter();
        let saved = Saved {
            addresses: memory.addresses,
            routes: routes
                .map(|(from, index, to, left)| (from, index, to, now + left.as_secs()))
                .collect(),
        };
        self.replace("memory.json", &serde_json::to_vec(&saved)?, false)
    }

    fn read<T: DeserializeOwned>(&self, name: &str) -> io::Result<Option<T>> {
        match fs::read(self.directory.join(name)) {
            Ok(content) => Ok(Some(serde_json::from_slice(&content)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Une coupure laisse l'ancien contenu ou le nouveau. `durable` : même de courant.
    fn replace(&self, name: &str, content: &[u8], durable: bool) -> io::Result<()> {
        let temporary = self.directory.join(format!("{name}.tmp"));
        // Un fichier laissé là par un arrêt garderait ses droits.
        _ = fs::remove_file(&temporary);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(content)?;
        if durable {
            file.sync_all()?;
        }
        fs::rename(&temporary, self.directory.join(name))?;
        if durable {
            File::open(&self.directory)?.sync_all()?;
        }
        Ok(())
    }
}

pub fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}

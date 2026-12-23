//! Sans bureau graphique, personne ne peut demander le mot de passe : `loquet` le
//! fait alors lui-même dans le terminal, avec `pkttyagent`.

use std::{
    io::{self, IsTerminal, Read},
    process::{self, Child, Command, Stdio},
};

/// Retiré en même temps que la valeur.
pub struct Agent(Child);

impl Agent {
    /// Rien sans terminal, ou sans `pkttyagent` : la demande sera alors refusée,
    /// sauf si un agent graphique répond.
    pub fn start() -> Option<Self> {
        if !io::stdin().is_terminal() {
            return None;
        }
        let mut child = Command::new("pkttyagent")
            // `--fallback` : un agent graphique déjà là garde la main.
            .args(["--fallback", "--notify-fd", "1", "--process"])
            .arg(process::id().to_string())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        // Il ferme ce descripteur une fois enregistré : la demande peut partir.
        let _ = child.stdout.take()?.read_to_end(&mut Vec::new());
        Some(Self(child))
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

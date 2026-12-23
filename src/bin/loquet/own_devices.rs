//! Mes PC et les appareils partagés, dans la sortie de `loquet status`.

use loquet::protocol::{Device, SharedDevice};

use crate::{describe_device, join, messages::Messages};

pub fn describe(devices: &[Device], messages: &Messages) -> String {
    let mut lines = vec![messages.own_devices.to_owned()];
    if devices.is_empty() {
        lines.push(format!("  {}", messages.no_devices));
    }
    lines.extend(
        devices
            .iter()
            .map(|device| format!("  {}", describe_device(device, messages))),
    );
    lines.join("\n")
}

/// Ceux d'autres comptes qui ne sont à aucun membre, comme `tour (100.64.0.7), bob@github`.
pub fn describe_shared(devices: &[SharedDevice], messages: &Messages) -> String {
    let mut lines = vec![messages.shared_devices.to_owned()];
    lines.extend(devices.iter().map(|device| {
        let line = format!("  {} ({})", device.name, join(&device.addresses));
        match &device.account {
            Some(account) => format!("{line}, {account}"),
            None => line,
        }
    }));
    lines.join("\n")
}

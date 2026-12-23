//! Mes PC, dans la sortie de `loquet status`.

use loquet::protocol::Device;

use crate::{describe_device, messages::Messages};

pub fn describe(devices: &[Device], messages: &Messages) -> String {
    let mut lines = vec![messages.own_devices.to_owned()];
    if devices.is_empty() {
        lines.push(format!("  {}", messages.no_devices));
    }
    lines.extend(
        devices
            .iter()
            .map(|device| format!("  {}", describe_device(device))),
    );
    lines.join("\n")
}

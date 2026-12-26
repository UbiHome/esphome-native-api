//! Minimal `no_std` consumer of the protocol core.
//!
//! Only built (never run) by CI, for targets without `std`:
//!
//! ```sh
//! cargo build -p no-std-check --target thumbv7em-none-eabihf --features esphome-native-api/version_2026_10_2
//! ```

#![no_std]

use esphome_native_api::Error;
use esphome_native_api::protocol::{Config, Event, Protocol};

/// Stand-in for a hardware random number generator, which this check has none of.
fn no_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_random);

/// Drives an encrypted connection the way a firmware would.
pub fn drive(key: &str, received: &[u8], mut transmit: impl FnMut(&[u8])) -> Result<(), Error> {
    let mut protocol = Protocol::new(Config::new("device").with_encryption_key(key)?);
    protocol.receive(received);
    while let Some(event) = protocol.poll()? {
        match event {
            Event::Transmit(bytes) => transmit(&bytes),
            Event::Message(message) => protocol.send(&message)?,
            Event::Close => break,
            _ => {}
        }
    }
    Ok(())
}

use std::net::Ipv4Addr;

use crate::*;

fn invitation() -> Invitation {
    Invitation {
        relay: Key([1; 32]),
        endpoint: "relay.example.org:51877".to_owned(),
        control: Ipv4Addr::new(10, 91, 0, 1),
        address: Some(Ipv4Addr::new(10, 91, 7, 3)),
        expires: 1_800_000_000,
        secret: Secret::random().unwrap(),
        inviter: Some(Inviter {
            key: Key([2; 32]),
            address: Ipv4Addr::new(10, 91, 4, 2),
            name: "tour".to_owned(),
        }),
    }
}

#[test]
fn a_code_says_what_was_put_in_it() {
    let mut invitation = invitation();
    assert_eq!(
        Invitation::parse(&invitation.code()).as_ref(),
        Ok(&invitation)
    );
    invitation.inviter = None;
    assert_eq!(
        Invitation::parse(&invitation.code()).as_ref(),
        Ok(&invitation)
    );
    invitation.address = None;
    assert_eq!(Invitation::parse(&invitation.code()), Ok(invitation));
}

#[test]
fn a_damaged_code_is_refused() {
    let code = invitation().code();
    for length in 0..code.len() {
        assert_eq!(Invitation::parse(&code[..length]), Err(InvalidCode));
    }
    for index in 0..code.len() {
        let mut damaged = code.clone().into_bytes();
        damaged[index] = if damaged[index] == b'A' { b'B' } else { b'A' };
        let damaged = String::from_utf8(damaged).unwrap();
        assert_eq!(Invitation::parse(&damaged), Err(InvalidCode), "{index}");
    }
}

#[test]
fn a_code_with_unsafe_values_is_refused() {
    let change = |change: fn(&mut Invitation)| {
        let mut invitation = invitation();
        change(&mut invitation);
        Invitation::parse(&invitation.code())
    };
    for refused in [
        change(|i| i.address = Some(Ipv4Addr::new(10, 92, 0, 3))),
        change(|i| i.address = Some(i.control)),
        change(|i| i.address = Some(Ipv4Addr::new(10, 91, 255, 255))),
        change(|i| i.control = Ipv4Addr::new(8, 8, 0, 1)),
        change(|i| i.endpoint = "relay.example.org\nPostUp = id:1".to_owned()),
        change(|i| i.endpoint = "relay.example.org".to_owned()),
        change(|i| i.inviter.as_mut().unwrap().address = Ipv4Addr::new(192, 168, 1, 1)),
        change(|i| i.inviter.as_mut().unwrap().address = i.address.unwrap()),
        change(|i| i.inviter.as_mut().unwrap().name = "a\u{1b}[2J".to_owned()),
        change(|i| i.inviter.as_mut().unwrap().key = i.relay),
    ] {
        assert_eq!(refused, Err(InvalidCode));
    }
}

#[test]
fn only_the_secret_and_the_right_keys_open_a_message() {
    let (secret, other) = (Secret::random().unwrap(), Secret::random().unwrap());
    let context = Context {
        relay: Key([1; 32]),
        inviter: Key([2; 32]),
        guest: Key([3; 32]),
    };
    let message = Joining {
        address: Ipv4Addr::new(10, 91, 0, 9),
        name: "x".repeat(63),
    };
    let sealed = secret.seal_joining(&message, &context).unwrap();
    assert_eq!(secret.open_joining(&sealed, &context), Some(message));
    assert_eq!(other.open_joining(&sealed, &context), None);
    // Le relais remplace une clé par une autre.
    for wrong in [
        Context {
            guest: Key([4; 32]),
            ..context
        },
        Context {
            inviter: Key([4; 32]),
            ..context
        },
        Context {
            relay: Key([4; 32]),
            ..context
        },
    ] {
        assert_eq!(secret.open_joining(&sealed, &wrong), None);
    }
    // Ou renvoie une demande à la place d'une réponse.
    assert_eq!(secret.open_acceptance(&sealed, &context), None);

    let text = String::from(sealed);
    let mut bytes = text.into_bytes();
    bytes[40] = if bytes[40] == b'A' { b'B' } else { b'A' };
    let forged = Sealed::try_from(String::from_utf8(bytes).unwrap()).unwrap();
    assert_eq!(secret.open_joining(&forged, &context), None);
}

#[test]
fn every_message_fits_in_a_packet() {
    let secret = Secret::random().unwrap();
    let key = Key([255; 32]);
    let context = Context {
        relay: key,
        inviter: key,
        guest: key,
    };
    let message = Joining {
        address: Ipv4Addr::new(10, 255, 255, 254),
        name: "x".repeat(63),
    };
    let arrival = Arrival {
        ticket: secret.ticket(),
        key,
        registered: Some(message.address),
        request: secret.seal_joining(&message, &context).unwrap(),
    };
    let envelope = Envelope {
        id: u32::MAX,
        body: Answer::Next(Some(arrival)),
    };
    assert!(serde_json::to_vec(&envelope).unwrap().len() < MAX_MESSAGE / 2);
}

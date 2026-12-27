//! Les écrans, sans terminal ni `loquetd` : des touches, des réponses, puis ce qui est dessiné.

use std::{fs, sync::atomic::Ordering};

use loquet::protocol::{PhoneLink, PhoneRoute, Progress, Refusal, RelayFailure, Request, Response};
use loquet_control::{Key, Ticket};
use ratatui::{
    Terminal,
    backend::TestBackend,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::Size,
};
use serde_json::{Value, json};

use super::{
    app::{App, Event},
    board::Known,
    view,
};
use crate::messages::in_language;

fn ticket() -> Ticket {
    Ticket::try_from(Key([7; 32]).to_string()).unwrap()
}

fn relay(invited: &[&str]) -> Value {
    let guest = |member: &&str| json!({"member": member, "seconds_left": 86400});
    json!({
        "link": "lq-relais",
        "address": "10.20.0.2",
        "endpoint": "relais.example.org:51877",
        "admin": true,
        "members": [["bob", "bob-pc"]],
        "invited": invited.iter().map(guest).collect::<Vec<_>>(),
        "joining": [],
        "to_separate": 1,
    })
}

fn app_with(relays: Value, openings: Value) -> App {
    let group = |name: &str, permanent: bool, openings: &Value| {
        json!({
            "name": name,
            "permanent": permanent,
            "active": permanent,
            "link": if permanent { "wg-amis" } else { "lq-relais" },
            "openings": openings,
            "members": [{
                "name": "bob",
                "devices": [{"name": "bob-pc", "addresses": ["10.20.0.3"]}],
                "incoming": {},
                "outgoing": {},
            }],
            "incoming": {"only": {"tcp": [{"from": 5173, "to": 5173}]}},
            "outgoing": "all",
        })
    };
    let status = json!({
        "lockdown": false,
        "groups": [group("relais", false, &openings), group("web", true, &json!([]))],
        "names": [],
        "conflicts": [],
    });
    let known = Known {
        status: serde_json::from_value(status).unwrap(),
        services: Vec::new(),
        links: Vec::new(),
        relays: serde_json::from_value(relays).unwrap(),
    };
    App::new(known, in_language("fr"))
}

fn app() -> App {
    app_with(json!([relay(&[])]), json!([]))
}

fn press(app: &mut App, codes: &[KeyCode]) {
    for code in codes {
        app.key(KeyEvent::new(*code, KeyModifiers::NONE), false);
    }
}

fn write(app: &mut App, text: &str) {
    for letter in text.chars() {
        press(app, &[KeyCode::Char(letter)]);
    }
}

/// Les lignes de l'écran, espaces insécables compris.
fn screen(app: &App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| view::draw(frame, app)).unwrap();
    let cells = &terminal.backend().buffer().content;
    let rows = cells.chunks(width as usize);
    let rows = rows.map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>());
    rows.collect::<Vec<_>>().join("\n").replace('\u{a0}', " ")
}

/// Vrai même si le texte continue sur la ligne suivante.
#[track_caller]
fn sees(app: &App, texts: &[&str]) {
    let shown = screen(app, 100, 30);
    let flat = shown.replace(['│', '\n'], " ");
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    for text in texts {
        assert!(flat.contains(text), "sans « {text} » :\n{shown}");
    }
}

/// Choisit cette ligne du menu ouvert.
#[track_caller]
fn pick(app: &mut App, label: &str) {
    press(app, &[KeyCode::Home]);
    for _ in 0..20 {
        let shown = screen(app, 100, 30);
        if shown
            .lines()
            .any(|line| line.contains('▸') && line.contains(label))
        {
            return press(app, &[KeyCode::Enter]);
        }
        press(app, &[KeyCode::Down]);
    }
    panic!("{label} introuvable :\n{}", screen(app, 100, 30));
}

fn add(app: &mut App, label: &str) {
    press(app, &[KeyCode::Char('a')]);
    pick(app, label);
}

fn go_to_relays(app: &mut App) {
    press(app, &[KeyCode::Left]);
    press(app, &[KeyCode::Down; 9]);
}

/// La seule demande envoyée, et son numéro.
#[track_caller]
fn sent(app: &mut App) -> (u64, Request) {
    assert_eq!(app.outbox.len(), 1);
    let (id, request) = app.outbox.remove(0);
    // `Request` ne se copie pas : elle passe par le même format que pour `loquetd`.
    let request = serde_json::to_value(&*request).unwrap();
    (id, serde_json::from_value(request).unwrap())
}

/// `loquetd` accepte, et l'attente commence.
fn starts(app: &mut App) -> super::app::Follow {
    let (id, _) = sent(app);
    app.handle(Event::Answer(id, Ok(Response::RelayStarted(ticket()))));
    sees(app, &["Le relais est contacté…"]);
    app.follows.remove(0)
}

fn invite_bob(app: &mut App) {
    add(app, "Inviter quelqu'un");
    write(app, "bob");
    press(app, &[KeyCode::Enter]);
}

fn code() -> String {
    format!("loquet1-{}", "aB3_".repeat(60))
}

#[test]
fn the_relays_page_shows_who_is_there_and_who_is_awaited() {
    let mut app = app_with(json!([relay(&["chloé"])]), json!([]));
    go_to_relays(&mut app);
    sees(
        &app,
        &[
            "RELAIS",
            "lq-relais tu l'administres · 10.20.0.2 · relais.example.org:51877",
            "bob: bob-pc",
            "chloé: invité, pas encore de réponse (reste 24 h)",
            "doit encore oublier : 1",
        ],
    );
    press(
        &mut app,
        &[KeyCode::Right, KeyCode::Down, KeyCode::Char('s')],
    );
    sees(&app, &["en attente avec « chloé »", "Échap revenir"]);
    press(&mut app, &[KeyCode::Enter]);
    let (_, request) = sent(&mut app);
    assert!(matches!(
        request,
        Request::RelayCancel { member, only: None } if member == "chloé"
    ));

    let mut app = app_with(json!([]), json!([]));
    go_to_relays(&mut app);
    sees(&app, &["Aucun relais. « a » pour en rejoindre un"]);
    press(&mut app, &[KeyCode::Char('a'), KeyCode::Enter]);
    sees(&app, &["Rejoindre un relais", "Colle ici le code"]);
}

#[test]
fn a_pasted_code_may_be_cut_into_lines() {
    let mut app = app();
    add(&mut app, "Rejoindre un relais");
    let code = code();
    app.paste(&format!("{}\n{}\r\n", &code[..80], &code[80..]));
    press(&mut app, &[KeyCode::Enter]);
    let (id, request) = sent(&mut app);
    let Request::RelayJoin {
        code: given,
        link: None,
        member: None,
        group: None,
    } = request
    else {
        panic!("not a join");
    };
    assert_eq!(given, code);

    // Un refus rend ce qui était écrit.
    let refusal = Refusal::ExpiredInvitation;
    app.handle(Event::Answer(id, Ok(Response::Refused(refusal))));
    sees(&app, &["Cette invitation a expiré", "Code"]);
}

#[test]
fn joining_can_be_cancelled_or_left_alone() {
    for goes_on in [true, false] {
        let mut app = app();
        add(&mut app, "Rejoindre un relais");
        write(&mut app, "loquet1-abc");
        press(&mut app, &[KeyCode::Enter]);
        let follow = starts(&mut app);
        sees(&app, &["Entrée laisser faire", "Échap annuler"]);
        press(
            &mut app,
            &[if goes_on {
                KeyCode::Enter
            } else {
                KeyCode::Esc
            }],
        );
        assert!(app.modals.is_empty());
        assert!(follow.stop.load(Ordering::SeqCst));
        if goes_on {
            assert!(app.outbox.is_empty());
        } else {
            let (_, request) = sent(&mut app);
            assert!(matches!(
                request,
                Request::RelayCancel { only: Some(only), .. } if only == ticket()
            ));
        }
        // Ce que dit l'autre fil n'intéresse plus personne.
        app.handle(Event::Relay(follow.id, Ok(Progress::Waiting)));
        assert!(app.modals.is_empty());
    }
}

#[test]
fn an_invitation_shows_its_code_alone_then_erases_it() {
    let mut app = app();
    invite_bob(&mut app);
    let follow = starts(&mut app);
    let code = code();
    let ready = Progress::Ready {
        code: code.clone(),
        only_known: false,
    };
    app.handle(Event::Relay(follow.id, Ok(ready)));
    for (width, height) in [(100, 30), (40, 12)] {
        let shown = screen(&app, width, height);
        // Rien d'autre sur ses lignes : elles se suivent sans rien au milieu.
        let rows = shown.lines().skip(view::CODE_ROW as usize);
        let rows = rows.take(code.len().div_ceil(width as usize));
        assert_eq!(rows.collect::<String>().trim_end(), code);
        assert!(shown.contains("Entrée effacer"), "{shown}");
        assert_eq!(
            view::shown_code(&app, Size::new(width, height)),
            Some(&*code)
        );
    }
    sees(&app, &["Code pour « bob »", "à personne d'autre"]);

    // Une touche en trop ne l'efface pas, la coupure le cache.
    press(&mut app, &[KeyCode::Char('x'), KeyCode::Char('!')]);
    assert!(!screen(&app, 100, 30).contains("loquet1-"));
    press(&mut app, &[KeyCode::Esc]);
    assert!(screen(&app, 100, 30).contains("loquet1-"));

    press(&mut app, &[KeyCode::Enter]);
    assert!(app.modals.is_empty());
    assert!(!screen(&app, 100, 30).contains("loquet1-"));
    assert_eq!(view::shown_code(&app, Size::new(100, 30)), None);
}

#[test]
fn an_awaited_invitation_is_cancelled_by_the_thread_that_waits() {
    let mut app = app();
    invite_bob(&mut app);
    let follow = starts(&mut app);
    // Une touche en trop n'annule rien.
    press(&mut app, &[KeyCode::Enter, KeyCode::Char('q')]);
    assert!(!follow.stop.load(Ordering::SeqCst));
    press(&mut app, &[KeyCode::Esc]);
    assert!(follow.stop.load(Ordering::SeqCst));
    assert!(app.outbox.is_empty());
    app.handle(Event::Relay(follow.id, Ok(Progress::Contacting)));
    sees(&app, &["Annulé : rien n'a été ajouté"]);
}

#[test]
fn a_silent_relay_or_a_refusal_gives_back_what_was_written() {
    let silent = "Le relais ne répond pas. L'invitation est annulée";
    for (progress, explanation) in [
        (Progress::Contacting, silent),
        (
            Progress::Failed(RelayFailure::CannotAdd),
            "a changé entre-temps",
        ),
    ] {
        let mut app = app();
        invite_bob(&mut app);
        let follow = starts(&mut app);
        app.handle(Event::Relay(follow.id, Ok(progress)));
        sees(
            &app,
            &[explanation, "Inviter quelqu'un par le relais", "bob"],
        );
    }
}

#[test]
fn a_phone_shows_its_qr_code_only_until_it_is_erased() {
    let mut app = app();
    press(&mut app, &[KeyCode::Right]);
    add(&mut app, "Ajouter un téléphone à « bob »");
    press(&mut app, &[KeyCode::Enter]);
    let request = serde_json::to_value(&*app.outbox[0].1).unwrap();
    assert_eq!(request["relay_invite"]["member"], "bob");
    assert_eq!(request["relay_invite"]["group"], "relais");
    assert!(request["relay_invite"]["phone"].is_string());
    let follow = starts(&mut app);
    let link = PhoneLink {
        device: "bob-telephone".to_owned(),
        address: [10, 20, 0, 4].into(),
        relay: Key([8; 32]),
        endpoint: "relais.example.org:51877".to_owned(),
        control: [10, 20, 0, 1].into(),
        pc: Key([1; 32]),
        pc_address: [10, 20, 0, 2].into(),
        page: None,
    };
    app.handle(Event::Relay(follow.id, Ok(Progress::Phone(link))));
    let small = screen(&app, 80, 24);
    assert!(small.contains("Agrandis cette fenêtre"), "{small}");
    assert!(!small.contains('█'));
    let large = screen(&app, 120, 60);
    assert!(large.contains("Scanner un QR code"), "{large}");
    assert!(large.contains("█▀▀▀▀▀█"));

    press(&mut app, &[KeyCode::Enter]);
    assert!(!screen(&app, 120, 60).contains('█'));
    sees(
        &app,
        &["« bob-telephone » est ajouté", "n'est gardé nulle part"],
    );
}

const SERVER: &str = "8wRKHSUnkHMSMYp0ObY0uTXmsjnKSZXvzldchvmGGiY=";

/// Une box, avec ces groupes, et un relais si `has_relay`.
fn app_with_box(groups: &[&str], has_relay: bool) -> App {
    let groups = groups.iter().map(|name| {
        json!({
            "name": name, "permanent": false, "active": false, "link": "lq-freebox",
            "members": [], "incoming": {"only": {}}, "outgoing": "all",
        })
    });
    let status = json!({
        "lockdown": false, "groups": groups.collect::<Vec<_>>(), "names": [], "conflicts": [],
    });
    let link = json!({
        "name": "lq-freebox", "in_nixos": false, "addresses": ["192.168.27.65"],
        "endpoint": "box.example.org:51820", "server_key": SERVER,
    });
    let relays = if has_relay {
        json!([relay(&[])])
    } else {
        json!([])
    };
    let known = Known {
        status: serde_json::from_value(status).unwrap(),
        services: Vec::new(),
        links: vec![serde_json::from_value(link).unwrap()],
        relays: serde_json::from_value(relays).unwrap(),
    };
    App::new(known, in_language("fr"))
}

fn phone_file(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("loquet-{name}-{}.conf", std::process::id()));
    let text =
        include_str!("../phone_file.conf").replace("/32\nEndpoint", "/32, 0.0.0.0/0\nEndpoint");
    fs::write(&path, text + "\n").unwrap();
    path
}

#[test]
fn a_phone_is_added_with_the_file_of_a_box() {
    let path = phone_file("phone");
    let mut app = app_with_box(&["maison"], true);
    press(&mut app, &[KeyCode::Down; 9]);
    add(&mut app, "Ajouter un téléphone");
    sees(
        &app,
        &[
            "Avec le fichier de ma box ou d'un serveur",
            "Par mon relais",
        ],
    );
    press(&mut app, &[KeyCode::Enter]);
    // Glissé dans la fenêtre, comme le font les terminaux.
    app.paste(&format!("'{}' ", path.display()));
    press(&mut app, &[KeyCode::Tab]);
    write(&mut app, "ethan");
    sees(
        &app,
        &["ethan-telephone", "maison", "Lien trouvé : lq-freebox"],
    );
    // Ce qui est écrit à la main n'est plus remplacé.
    press(&mut app, &[KeyCode::Tab]);
    write(&mut app, "-2");
    press(&mut app, &[KeyCode::Up, KeyCode::Backspace]);
    sees(&app, &["ethan-telephone-2"]);
    write(&mut app, "n");
    press(&mut app, &[KeyCode::Enter]);
    let request = serde_json::to_string(&*app.outbox[0].1).unwrap();
    assert!(!request.contains("AAECAwQF"), "the private key left");
    let (id, request) = sent(&mut app);
    let Request::PhoneAdd {
        member,
        device,
        group,
        link,
        ..
    } = request
    else {
        panic!("not a phone");
    };
    assert_eq!(
        [&*member, &*device, &*group, &*link],
        ["ethan", "ethan-telephone-2", "maison", "lq-freebox"]
    );
    let route = PhoneRoute {
        pc_address: [192, 168, 27, 65].into(),
        page: None,
    };
    app.handle(Event::Answer(id, Ok(Response::PhoneAdded(route))));
    assert!(screen(&app, 120, 60).contains("█▀▀▀▀▀█"));
    press(&mut app, &[KeyCode::Enter]);
    sees(
        &app,
        &[
            "Rien de nouveau n'est ouvert",
            "▸ Le garder",
            "Le supprimer",
        ],
    );
    press(&mut app, &[KeyCode::Enter]);
    assert!(path.exists());
    fs::remove_file(path).unwrap();
}

#[test]
fn the_group_of_a_phone_is_proposed_only_without_a_doubt() {
    let path = phone_file("group");
    for (groups, proposed) in [
        (&[][..], "freebox"),
        (&["maison"], "maison"),
        (&["maison", "amis"], "Choisis le groupe : maison, amis"),
    ] {
        let mut app = app_with_box(groups, false);
        press(&mut app, &[KeyCode::Down; 9]);
        // Sans relais, la question du chemin n'est pas posée.
        add(&mut app, "Ajouter un téléphone");
        app.paste(path.to_str().unwrap());
        press(&mut app, &[KeyCode::Tab]);
        write(&mut app, "ethan");
        sees(&app, &[proposed]);
        press(&mut app, &[KeyCode::Enter]);
        if groups.len() > 1 {
            sees(&app, &["À remplir : Groupe"]);
            continue;
        }
        let (id, _) = sent(&mut app);
        let refusal = Refusal::OwnConfig("lq-freebox".to_owned());
        app.handle(Event::Answer(id, Ok(Response::Refused(refusal))));
        sees(&app, &["Ce fichier est celui de ce PC", "ethan"]);
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn a_link_whose_relay_is_gone_can_still_be_removed() {
    let mut app = app();
    go_to_relays(&mut app);
    press(
        &mut app,
        &[KeyCode::Right, KeyCode::Char('s'), KeyCode::Enter],
    );
    let (id, request) = sent(&mut app);
    assert!(matches!(request, Request::LinkRemove { force: false, .. }));
    app.handle(Event::Answer(
        id,
        Ok(Response::Refused(Refusal::RelayPending(2))),
    ));
    sees(&app, &["des PC retirés : 2", "Entrée supprimer quand même"]);
    press(&mut app, &[KeyCode::Enter]);
    let (_, request) = sent(&mut app);
    assert!(matches!(
        request,
        Request::LinkRemove { link, force: true } if link == "lq-relais"
    ));
}

#[test]
fn one_permission_of_one_member_is_extended_and_closed_alone() {
    let opening = json!([{
        "id": 4,
        "member": "bob",
        "permission": {"direction": "incoming", "target": {"ports": ["tcp", {"from": 5173, "to": 5173}]}},
        "seconds_left": 600,
    }]);
    let mut app = app_with(json!([]), opening);
    press(&mut app, &[KeyCode::Right, KeyCode::Enter]);
    pick(&mut app, "Prolonger « TCP 5173 pour bob »");
    press(&mut app, &[KeyCode::Enter]);
    let (_, request) = sent(&mut app);
    assert!(matches!(
        request,
        Request::Extend {
            opening: Some(4),
            seconds: 1800,
            ..
        }
    ));
    let mut app = app_with(json!([]), json!([]));
    press(&mut app, &[KeyCode::Right, KeyCode::Enter]);
    assert!(!screen(&app, 100, 30).contains("Prolonger"));
}

#[test]
fn a_member_of_a_permanent_group_can_be_read() {
    let mut app = app();
    press(&mut app, &[KeyCode::Down, KeyCode::Right, KeyCode::Enter]);
    sees(
        &app,
        &[
            "Appareil « bob-pc » : 10.20.0.3",
            "modifie services.loquet.groups",
        ],
    );
}

#[test]
fn an_export_never_replaces_a_file() {
    let folder = std::env::temp_dir().join(format!("loquet-export-{}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    let file = folder.join("relais.nix");
    let export = || {
        let group = json!({
            "name": "relais", "permanent": false, "active": false, "link": "lq-relais",
            "members": [], "incoming": {"only": {}}, "outgoing": "all",
        });
        let export = json!({
            "group": group, "link": "wg-relais", "imported": null, "services": [],
            "primaries": {}, "declared_twice": false, "unreachable": [], "lost_services": [],
        });
        Response::Export(Box::new(serde_json::from_value(export).unwrap()))
    };
    let mut app = app();
    for (index, expected) in ["Écrit dans", "existe déjà"].into_iter().enumerate() {
        press(&mut app, &[KeyCode::Char('m')]);
        pick(&mut app, "Le garder dans NixOS");
        sees(&app, &["~/loquet-relais.nix"]);
        press(&mut app, &[KeyCode::Backspace; 20]);
        write(&mut app, file.to_str().unwrap());
        press(&mut app, &[KeyCode::Enter]);
        let (id, request) = sent(&mut app);
        assert!(matches!(request, Request::Export { group } if group == "relais"));
        if index == 1 {
            fs::write(&file, "à moi").unwrap();
        }
        app.handle(Event::Answer(id, Ok(export())));
        sees(&app, &[expected]);
        if index == 0 {
            let code = fs::read_to_string(&file).unwrap();
            assert!(code.contains("services.loquet"), "{code}");
            press(&mut app, &[KeyCode::Enter]);
        }
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "à moi");
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn small_windows_keep_the_keys_of_every_new_screen() {
    let windows: [&[KeyCode]; 3] = [
        &[KeyCode::Char('a')],
        &[KeyCode::Char('a'), KeyCode::Enter],
        &[KeyCode::Right, KeyCode::Enter],
    ];
    for keys in windows {
        let mut app = app_with(json!([relay(&["chloé"])]), json!([]));
        go_to_relays(&mut app);
        press(&mut app, keys);
        let shown = screen(&app, 40, 12);
        assert!(shown.contains("Échap annuler"), "{shown}");
        assert!(shown.contains("Entrée "), "{shown}");
        assert!(shown.contains('▸'), "{shown}");
    }
    let mut app = app();
    press(&mut app, &[KeyCode::Char('?')]);
    let shown = screen(&app, 80, 24);
    assert!(shown.contains("relais : le rejoindre, inviter"), "{shown}");
    assert!(shown.contains("quitter sans rien fermer"), "{shown}");
}

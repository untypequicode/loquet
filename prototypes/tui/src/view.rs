//! Le dessin. Seulement les couleurs du terminal : une couleur d'accent, et le rouge
//! pour ce qui est coupé, sensible ou refusé. Chaque couleur double un mot ou un signe.

use std::time::Duration;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect, Size},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use crate::{
    Action, App, Field, Lasting, Modal, OpenForm, PASSWORD, Tone,
    data::{Group, Kind, Opening, Scope, State},
};

const MIN: Size = Size::new(40, 12);
/// En dessous, un seul volet à la fois.
const TWO_PANES: u16 = 72;
/// À partir de là, membres et autorisations côte à côte.
const TWO_COLUMNS: u16 = 108;
const STATUS: usize = 27;

const ACCENT: Color = Color::Magenta;
const ALERT: Color = Color::Red;

pub fn is_tiny(size: Size) -> bool {
    size.width < MIN.width || size.height < MIN.height
}

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if is_tiny(area.as_size()) {
        tiny(frame, app, area);
        return;
    }
    let short = area.height < 18;
    let width = area.width as usize - 2;
    let notice = notice(app, width);
    let keys = footer(app, width, short);
    let banner = u16::from(app.cut_since.is_some());
    let [top, cut, _, body, message, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(banner),
        Constraint::Length(u16::from(!short)),
        Constraint::Fill(1),
        Constraint::Length(notice.len() as u16),
        Constraint::Length(keys.len() as u16),
    ])
    .areas(area);

    header(frame, app, inset(top));
    if let Some(since) = &app.cut_since {
        let text = if width >= 76 {
            format!(" ■ COUPURE D'URGENCE depuis {since} : tout est coupé, sauf Mes PC.   ! lever")
        } else {
            " ■ COUPURE D'URGENCE    ! lever".to_owned()
        };
        frame.render_widget(Paragraph::new(text).fg(ALERT).bold().reversed(), cut);
    }
    if area.width >= TWO_PANES {
        let left = if area.width >= 120 { 34 } else { 28 };
        let [left, line, right] = Layout::horizontal([
            Constraint::Length(left),
            Constraint::Length(2),
            Constraint::Fill(1),
        ])
        .areas(inset(body));
        list(frame, app, left);
        let rule = vec![Line::from("│").dim(); line.height as usize];
        frame.render_widget(Paragraph::new(rule), line);
        detail(frame, app, right);
    } else if app.in_detail {
        detail(frame, app, inset(body));
    } else {
        list(frame, app, inset(body));
    }
    frame.render_widget(Paragraph::new(notice), inset(message));
    frame.render_widget(Paragraph::new(keys), inset(bottom));

    if let Some(modal) = app.modals.last() {
        frame.buffer_mut().set_style(body, Modifier::DIM);
        dialog(frame, app, modal);
    }
}

fn inset(area: Rect) -> Rect {
    Rect {
        x: area.x + 1,
        width: area.width - 2,
        ..area
    }
}

fn header(frame: &mut Frame, app: &App, area: Rect) {
    let clock = app.clock(app.now);
    let label = if area.width >= 72 {
        "maquette, fausses données (T : +10 min)"
    } else {
        "maquette"
    };
    let mut line = Line::from(vec!["Loquet".bold(), "  ".into(), label.dim()]);
    push_right(&mut line, clock.into(), area.width as usize);
    frame.render_widget(line, area);
}

/// Sous la taille minimale : seulement la coupure et la sortie.
fn tiny(frame: &mut Frame, app: &App, area: Rect) {
    let mut text = match app.modals.last() {
        Some(Modal::Cut) => "Tout couper, sauf Mes PC ? Entrée : oui. Échap : non.".to_owned(),
        Some(Modal::Password { input, error, .. }) => format!(
            "{}Mot de passe : {}",
            if error.is_some() { "Refusé. " } else { "" },
            "•".repeat(input.chars().count())
        ),
        _ => format!(
            "{} Fenêtre trop petite : {}×{}, il faut {}×{}. q quitter",
            if app.cut_since.is_some() {
                "■ COUPÉ, ! lever."
            } else {
                "! tout couper."
            },
            area.width,
            area.height,
            MIN.width,
            MIN.height
        ),
    };
    text.insert_str(0, "Loquet. ");
    let lines: Vec<Line> = wrap(&text, area.width as usize)
        .into_iter()
        .map(Line::from)
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

// ---- Volet de gauche

fn list(frame: &mut Frame, app: &App, area: Rect) {
    let width = area.width as usize;
    let mut lines = vec![section("GROUPES", "", width)];
    for (index, group) in app.groups.iter().enumerate() {
        let (sign, _) = group_state(app, group);
        let right = if app.cut_since.is_some() && group.kind != Kind::Own {
            "coupé".to_owned()
        } else {
            match (group.kind, group.state()) {
                (Kind::Own, _) => "toujours".to_owned(),
                (Kind::Permanent, State::Open) if !group.closed => "permanent".to_owned(),
                (Kind::Permanent, State::Off) => "fermé".to_owned(),
                (_, State::Off) => "éteint".to_owned(),
                _ => soonest(app, group.whole().into_iter(), &group.openings),
            }
        };
        let mut line = Line::from(vec![sign, " ".into(), group.name.into()]);
        push_right(&mut line, right.into(), width - 3);
        lines.push(row(line, index == app.group, !app.in_detail, width));
    }
    scroll(frame, area, lines, app.group + 1);
}

/// Le temps de l'ouverture du groupe entier, sinon de la première à se terminer.
fn soonest<'a>(
    app: &App,
    whole: impl Iterator<Item = &'a Opening>,
    openings: &'a [Opening],
) -> String {
    let mut candidates: Vec<&Opening> = whole.collect();
    if candidates.is_empty() {
        candidates = openings.iter().collect();
    }
    candidates
        .iter()
        .filter_map(|o| o.until)
        .min()
        .map_or("redémarrage".to_owned(), |until| {
            short_time(until.saturating_duration_since(app.now))
        })
}

// ---- Volet de droite

fn detail(frame: &mut Frame, app: &App, area: Rect) {
    let group = app.current();
    let width = area.width as usize;
    let (sign, state) = group_state(app, group);
    let mut title = Line::from(vec![
        sign,
        " ".into(),
        group.name.bold(),
        "  ".into(),
        state.into(),
    ]);
    if let Some(whole) = group.whole() {
        title.push_span(format!(", {}", left(app, whole)));
    }
    let link = group.link.unwrap_or("aucun lien choisi");
    let kind = match group.kind {
        Kind::Own => "Groupe des appareils de ton compte Tailscale".to_owned(),
        Kind::Permanent if width >= 70 => {
            format!("Groupe permanent · déclaré dans NixOS, lecture seule · {link}")
        }
        Kind::Permanent => "Permanent · déclaré dans NixOS, lecture seule".to_owned(),
        Kind::Restricted => format!("Groupe limité · {link}"),
    };
    let [head, rest] = Layout::vertical([Constraint::Length(2), Constraint::Fill(1)]).areas(area);
    frame.render_widget(
        Paragraph::new(vec![title, Line::from(clip(&kind, width)).dim()]),
        head,
    );

    let gap = u16::from(area.height >= 13);
    let rest = Rect {
        y: rest.y + gap,
        height: rest.height.saturating_sub(gap),
        ..rest
    };
    let count = group.members.len();
    if area.width >= TWO_COLUMNS {
        let [members, _, permissions] = Layout::horizontal([
            Constraint::Max(76),
            Constraint::Length(3),
            Constraint::Max(60),
        ])
        .areas(rest);
        let (lines, at) = member_lines(app, group, members.width as usize);
        scroll(frame, members, lines, at);
        let (lines, at) = permission_lines(app, group, permissions.width as usize, true);
        scroll(frame, permissions, lines, at);
    } else {
        let spaced = gap == 1;
        let (mut lines, at) = member_lines(app, group, width);
        let (more, more_at) = permission_lines(app, group, width, spaced);
        if spaced {
            lines.push(Line::default());
        }
        let selected = if app.row < count {
            at
        } else {
            lines.len() + more_at
        };
        lines.extend(more);
        scroll(frame, rest, lines, selected);
    }
}

fn member_lines<'a>(app: &App, group: &'a Group, width: usize) -> (Vec<Line<'a>>, usize) {
    let title = if group.kind == Kind::Own {
        "APPAREILS"
    } else {
        "MEMBRES"
    };
    let mut lines = vec![section(title, "", width)];
    let names = 10;
    let devices = (width - 3).saturating_sub(2 + names + STATUS);
    for (index, member) in group.members.iter().enumerate() {
        let (sign, status) = member_state(app, group, index);
        let mut spans = vec![sign, " ".into(), pad(member.name, names).into()];
        if devices >= 10 {
            spans.push(pad(member.devices, devices).dim());
        }
        spans.push(clip(&status, STATUS.min(width - 14)).into());
        lines.push(row(
            Line::from(spans),
            app.in_detail && app.row == index,
            true,
            width,
        ));
    }
    (lines, app.row + 1)
}

/// `spaced` : une ligne vide entre les deux sens.
fn permission_lines<'a>(
    app: &App,
    group: &'a Group,
    width: usize,
    spaced: bool,
) -> (Vec<Line<'a>>, usize) {
    let mut lines = Vec::new();
    let mut selected = 0;
    for (incoming, title, note) in [
        (true, "ENTRANT", "ce qu'ils peuvent joindre sur ce PC"),
        (false, "SORTANT", "ce que ce PC peut joindre chez eux"),
    ] {
        if !incoming && spaced {
            lines.push(Line::default());
        }
        lines.push(section(title, note, width));
        let of_way = group.permissions.iter().enumerate();
        for (index, permission) in of_way.filter(|(_, p)| p.incoming == incoming) {
            let at = group.members.len() + index;
            let mut line = Line::from(vec![
                permission_sign(app, group, index),
                " ".into(),
                pad(permission.name, if width < 50 { 15 } else { 17 }).into(),
                permission.ports.into(),
            ]);
            if permission.sensitive {
                push_right(&mut line, "▲ sensible".fg(ALERT), width.min(56) - 3);
            }
            if app.row == at {
                selected = lines.len();
            }
            lines.push(row(line, app.in_detail && app.row == at, true, width));
        }
    }
    (lines, selected)
}

// ---- États

fn open_sign() -> Span<'static> {
    "●".fg(ACCENT)
}

fn partly_sign() -> Span<'static> {
    "◐".fg(ACCENT)
}

fn group_state(app: &App, group: &Group) -> (Span<'static>, &'static str) {
    if app.cut_since.is_some() && group.kind != Kind::Own {
        return ("■".fg(ALERT), "coupé");
    }
    match (group.kind, group.state()) {
        (Kind::Own, _) => (open_sign(), "toujours ouvert"),
        (_, State::Open) => (open_sign(), "ouvert"),
        (_, State::Partly) => (partly_sign(), "ouvert en partie"),
        (Kind::Permanent, State::Off) => ("○".into(), "fermé"),
        (_, State::Off) => ("○".into(), "éteint"),
    }
}

fn member_state(app: &App, group: &Group, member: usize) -> (Span<'static>, String) {
    if app.cut_since.is_some() && group.kind != Kind::Own {
        return ("■".fg(ALERT), "coupé".to_owned());
    }
    match group.state() {
        State::Open => return (open_sign(), "ouvert".to_owned()),
        State::Off => return ("○".into(), String::new()),
        State::Partly => {}
    }
    let mine: Vec<&Opening> = group
        .openings
        .iter()
        .filter(|o| o.scope.member.is_none_or(|only| only == member))
        .collect();
    if let Some(full) = mine.iter().find(|o| o.scope.permission.is_none()) {
        return (open_sign(), format!("ouvert, {}", left(app, full)));
    }
    match mine[..] {
        [] => ("○".into(), "bloqué".to_owned()),
        [one] => {
            let name = one.scope.permission.map(|p| group.permission_name(p));
            let time = one.until.map_or("redémarrage".to_owned(), |until| {
                short_time(until.saturating_duration_since(app.now))
            });
            (
                partly_sign(),
                format!("{}, {time}", name.unwrap_or_default()),
            )
        }
        _ => (partly_sign(), format!("{} autorisations", mine.len())),
    }
}

/// Ce que cette autorisation laisse passer en ce moment, pour au moins un membre.
fn permission_sign(app: &App, group: &Group, permission: usize) -> Span<'static> {
    if app.cut_since.is_some() && group.kind != Kind::Own {
        return "■".fg(ALERT);
    }
    let this = Scope {
        member: None,
        permission: Some(permission),
    };
    let everyone = group.openings.iter().any(|o| o.scope.contains(&this));
    if group.state() == State::Open || everyone {
        open_sign()
    } else if group.openings.iter().any(|o| o.scope.overlaps(&this)) {
        partly_sign()
    } else {
        "○".into()
    }
}

fn left(app: &App, opening: &Opening) -> String {
    match opening.until {
        None => "jusqu'au redémarrage".to_owned(),
        Some(until) => long_time(until.saturating_duration_since(app.now)),
    }
}

fn long_time(left: Duration) -> String {
    let seconds = left.as_secs();
    let (hours, minutes, rest) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match (hours, minutes) {
        (0, 0) => format!("{rest} s"),
        (0, _) => format!("{minutes} min {rest:02} s"),
        (1..24, _) => format!("{hours} h {minutes:02} min {rest:02} s"),
        _ => format!("{} j {} h {minutes:02} min", hours / 24, hours % 24),
    }
}

/// Sans les secondes, sauf dans les cinq dernières minutes.
fn short_time(left: Duration) -> String {
    let seconds = left.as_secs();
    match seconds {
        0..=300 => long_time(left),
        301..3600 => format!("{} min", seconds / 60),
        3600..86400 => format!("{} h {:02}", seconds / 3600, seconds / 60 % 60),
        _ => format!("{} j {} h", seconds / 86400, seconds / 3600 % 24),
    }
}

// ---- Bas de l'écran

fn notice(app: &App, width: usize) -> Vec<Line<'static>> {
    let Some((tone, text, _)) = &app.notice else {
        return vec![Line::default()];
    };
    let error = *tone == Tone::Error;
    let text = if error {
        format!("Erreur : {text}")
    } else {
        text.clone()
    };
    wrap(&text, width.min(110) - 2)
        .into_iter()
        .enumerate()
        .map(|(i, text)| {
            let sign = match (i, error) {
                (0, true) => "✗ ".fg(ALERT).bold(),
                (0, false) => "› ".fg(ACCENT).bold(),
                _ => "  ".into(),
            };
            Line::from(vec![sign, text.into()])
        })
        .collect()
}

fn footer(app: &App, width: usize, short: bool) -> Vec<Line<'static>> {
    let group = app.current();
    let target = if !app.in_detail {
        group.name.to_owned()
    } else {
        group.scope_name(app.target())
    };
    let cut = if app.cut_since.is_some() {
        ("!", "lever la coupure")
    } else {
        ("!", "coupure d'urgence")
    };
    let movement = if app.in_detail {
        vec![("↑↓", "choisir"), ("←", "groupes")]
    } else {
        vec![("↑↓", "choisir"), ("→", "détail")]
    };
    if short {
        let short_cut = if app.cut_since.is_some() {
            "lever"
        } else {
            "couper"
        };
        let keys = [
            ("o", "ouvrir"),
            ("f", "fermer"),
            ("!", short_cut),
            ("?", "aide"),
        ];
        return vec![spaced_hints(&keys, "  ")];
    }
    let already = group
        .openings
        .iter()
        .any(|o| o.scope.contains(&app.target()));
    let verb = if already { "prolonger" } else { "ouvrir" };
    let open = format!("{verb} : {target}");
    let mut first = vec![("o", open.as_str()), ("f", "fermer")];
    if app.cut_since.is_some() {
        first.clear();
    }
    let mut second = vec![cut, ("?", "aide"), ("q", "quitter")];
    if width >= 100 {
        first.extend(movement);
        first.append(&mut second);
        return vec![hints(&first)];
    }
    second.splice(0..0, movement.into_iter().filter(|_| width >= 70));
    vec![hints(&first), hints(&second)]
}

fn hints(keys: &[(&str, &str)]) -> Line<'static> {
    spaced_hints(keys, "   ")
}

fn spaced_hints(keys: &[(&str, &str)], gap: &'static str) -> Line<'static> {
    let mut line = Line::default();
    for (key, label) in keys {
        if !line.spans.is_empty() {
            line.push_span(gap);
        }
        line.push_span(Span::from((*key).to_owned()).fg(ACCENT).bold());
        line.push_span(format!(" {label}"));
    }
    line
}

// ---- Fenêtres

fn dialog(frame: &mut Frame, app: &App, modal: &Modal) {
    let screen = frame.area();
    // Pleine largeur à 80 colonnes : pas de bouts d'écran sur les bords.
    let width = if screen.width <= 84 { screen.width } else { 76 };
    let inner = width as usize - 4;
    let plain = |text: &str| -> Vec<Line<'static>> {
        wrap(text, inner).into_iter().map(Line::from).collect()
    };
    let (mut title, mut lines, mut keys): (String, Vec<Line>, Vec<(&str, &str)>) = match modal {
        Modal::Open(form) => (
            format!("Ouvrir : {}", app.groups[form.group].name),
            open_form(app, form, inner),
            vec![
                ("Entrée", "ouvrir"),
                ("↑↓←→", "changer"),
                ("Échap", "annuler"),
            ],
        ),
        Modal::Cut => {
            let mut lines = plain("Couper tout de suite tous les accès, sauf Mes PC ?");
            lines.push(Line::default());
            lines.extend(plain(
                "Les connexions en cours s'arrêtent. La coupure dure même après un redémarrage, \
                 jusqu'à ce que tu la lèves avec ton mot de passe.",
            ));
            (
                "■ Coupure d'urgence".to_owned(),
                lines,
                vec![("Entrée", "tout couper"), ("Échap", "annuler")],
            )
        }
        Modal::Password {
            action,
            input,
            error,
        } => {
            let (title, why, verb) = match action {
                Action::Lift => (
                    "Lever la coupure d'urgence",
                    "Seuls les groupes permanents seront rouverts. Les autres ouvertures sont \
                     perdues."
                        .to_owned(),
                    "lever",
                ),
                Action::Open(group, scope, _) => {
                    let group = &app.groups[*group];
                    (
                        "▲ Accès sensible",
                        format!(
                            "{} ({}) : cet accès permet de prendre le contrôle de ce PC ou de \
                             lire ses données.",
                            group.name,
                            group.scope_name(*scope)
                        ),
                        "ouvrir",
                    )
                }
            };
            let mut lines = plain(&why);
            lines.push(Line::default());
            lines.push(Line::from(vec![
                "Mot de passe  ".into(),
                "•".repeat(input.chars().count().min(inner - 16)).into(),
                " ".reversed(),
            ]));
            lines.push(Line::from(format!("(maquette : « {PASSWORD} »)")).dim());
            lines.extend(problem(error.as_deref(), inner));
            let mut keys = vec![("Entrée", verb), ("Échap", "annuler")];
            if matches!(action, Action::Open(..)) {
                keys.push(("Ctrl+X", "couper"));
            }
            (title.to_owned(), lines, keys)
        }
        Modal::Help => {
            let mut lines = Vec::new();
            for (key, text) in [
                ("↑ ↓", "choisir (ou j k)"),
                ("→ ←", "détail, groupes (ou l h)"),
                ("o", "ouvrir ou prolonger"),
                ("f", "fermer, sans mot de passe"),
                ("!", "tout couper, ou lever"),
                ("Ctrl+X", "! même dans un mot de passe"),
                ("q", "quitter sans rien fermer"),
            ] {
                lines.push(Line::from(vec![pad(key, 8).fg(ACCENT).bold(), text.into()]));
            }
            lines.push(Line::default());
            lines.push(Line::from(vec![
                open_sign(),
                " ouvert ".into(),
                partly_sign(),
                " en partie ○ fermé ".into(),
                "■".fg(ALERT),
                " coupé".into(),
            ]));
            ("Aide".to_owned(), lines, vec![("Échap", "revenir")])
        }
    };
    if app.cut_since.is_some() {
        // Dans une petite fenêtre, le bandeau est caché.
        title.push_str(" · ■ COUPÉ");
    }
    if inner < 46 {
        keys.retain(|(_, label)| *label != "changer");
    }
    lines.push(Line::default());
    let per_line = if inner < 46 { 2 } else { keys.len() };
    lines.extend(keys.chunks(per_line).map(hints));
    if lines.len() + 2 > screen.height as usize {
        lines.retain(|line| line.width() > 0);
    }
    let height = (lines.len() as u16 + 2).min(screen.height);
    let area = Rect {
        x: (screen.width - width) / 2,
        y: (screen.height - height) / 2,
        width,
        height,
    };
    let alert = matches!(modal, Modal::Cut);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(if alert { ALERT } else { ACCENT })
        .title(Line::from(format!(" {title} ")).bold());
    let content = inset(block.inner(area));
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(lines), content);
}

fn open_form(app: &App, form: &OpenForm, width: usize) -> Vec<Line<'static>> {
    let group = &app.groups[form.group];
    let label = |field, text: &str| {
        let chosen = form.field == field;
        let mark = if chosen { "▸ " } else { "  " };
        let style = if chosen {
            Style::new().bold()
        } else {
            Style::new()
        };
        vec![mark.fg(ACCENT).bold(), Span::styled(pad(text, 8), style)]
    };
    let spinner = |field, text: String| {
        let mut spans = label(
            field,
            if field == Field::Member {
                "À qui"
            } else {
                "Quoi"
            },
        );
        spans.push("‹ ".fg(ACCENT));
        spans.push(text.into());
        spans.push(" ›".fg(ACCENT));
        Line::from(spans)
    };
    let who = form.scope.member.map(|m| group.members[m].name);
    let mut lines = vec![
        spinner(Field::Member, who.unwrap_or("tous les membres").to_owned()),
        spinner(
            Field::Permission,
            form.scope.permission.map_or(
                format!("les {} autorisations", group.permissions.len()),
                |p| group.permission_name(p),
            ),
        ),
    ];

    let mut line = Line::from(label(Field::Lasting, "Durée"));
    for choice in form.choices(group) {
        let chosen = *choice == form.lasting;
        let text = match choice {
            Lasting::HalfHour => "30 min".to_owned(),
            Lasting::TwoHours => "2 h".to_owned(),
            Lasting::Free if chosen => format!("libre : {}", form.free),
            Lasting::Free => "libre".to_owned(),
            Lasting::UntilReboot => "jusqu'au redémarrage".to_owned(),
        };
        let size = 4 + text.chars().count() + 2;
        if line.width() + size > width + 1 {
            lines.push(std::mem::replace(&mut line, Line::from(" ".repeat(10))));
        }
        line.push_span(if chosen { "(•) " } else { "( ) " });
        line.push_span(if chosen { text.bold() } else { text.into() });
        if chosen && *choice == Lasting::Free {
            line.push_span(" ".reversed());
            line.push_span(" ");
        } else {
            line.push_span("  ");
        }
    }
    lines.push(line);
    lines.push(Line::default());

    // Ce qui va se passer, en une phrase.
    let what = match form.scope.permission {
        Some(p) if group.permissions[p].incoming => {
            format!("joindre {} sur ce PC", group.permissions[p].name)
        }
        Some(_) => String::new(),
        None => {
            let names: Vec<&str> = group
                .permissions
                .iter()
                .filter(|p| p.incoming)
                .map(|p| p.name)
                .collect();
            format!("joindre {} sur ce PC", names.join(", "))
        }
    };
    let end = match form.duration(group) {
        Ok(duration) => format!(" {}", app.end(duration.map(|d| app.now + d))),
        Err(_) => String::new(),
    };
    let mut summary = match (who, what.is_empty()) {
        (Some(who), true) => format!("Ce PC pourra tout joindre chez {who}{end}."),
        (None, true) => format!("Ce PC pourra tout joindre chez les membres{end}."),
        (Some(who), false) => format!("{who} pourra {what}{end}."),
        (None, false) => format!("Tous les membres pourront {what}{end}."),
    };
    // Dans une petite fenêtre, l'essentiel seulement.
    let narrow = width < 46;
    if !narrow && form.scope.permission.is_none() {
        let whom = who.unwrap_or("eux");
        summary.push_str(&format!(" Ce PC pourra tout joindre chez {whom}."));
    }
    if !narrow && who.is_some() && group.members.len() > 1 {
        summary.push_str(" Les autres ne gagnent aucun accès.");
    }
    if !narrow || form.error.is_none() {
        lines.extend(wrap(&summary, width).into_iter().map(Line::from));
    }
    if group.is_sensitive(form.scope) {
        let warning = if narrow {
            "▲ Sensible : mot de passe, 8 h max."
        } else {
            "▲ Accès sensible : mot de passe demandé, 8 h au maximum."
        };
        lines.extend(
            wrap(warning, width)
                .into_iter()
                .map(|l| Line::from(l).fg(ALERT)),
        );
    }
    lines.extend(problem(form.error.as_deref(), width));
    lines
}

fn problem(error: Option<&str>, width: usize) -> Vec<Line<'static>> {
    let Some(error) = error else {
        return Vec::new();
    };
    wrap(&format!("✗ {error}"), width)
        .into_iter()
        .map(|line| Line::from(line).fg(ALERT).bold())
        .collect()
}

// ---- Outils

fn section(title: &'static str, note: &'static str, width: usize) -> Line<'static> {
    let mut line = Line::from(title.bold());
    if !note.is_empty() && title.len() + 2 + note.chars().count() <= width {
        line.push_span("  ");
        line.push_span(note.dim());
    }
    line
}

/// Une ligne que l'on peut choisir. Choisie, elle porte `▸` et, si son volet a la
/// main, les couleurs inversées.
fn row(mut line: Line<'_>, chosen: bool, focused: bool, width: usize) -> Line<'_> {
    line.spans
        .insert(0, if chosen { "▸ " } else { "  " }.into());
    if !chosen {
        return line;
    }
    for span in &mut line.spans {
        span.style = Style::new();
    }
    let blank = width.saturating_sub(line.width());
    line.push_span(" ".repeat(blank));
    if focused {
        line.bold().reversed()
    } else {
        line.bold()
    }
}

/// Garde la ligne choisie visible, et dit s'il en reste au-dessus ou en dessous.
fn scroll(frame: &mut Frame, area: Rect, lines: Vec<Line>, selected: usize) {
    let (height, total) = (area.height as usize, lines.len());
    let first = if total <= height {
        0
    } else {
        // Une ligne de marge : la dernière porte l'indication « ↓ ».
        (selected + 2).saturating_sub(height).min(total - height)
    };
    frame.render_widget(Paragraph::new(lines).scroll((first as u16, 0)), area);
    if height < 2 {
        return;
    }
    let mut mark = |sign: &'static str, y: u16| {
        let x = area.x + area.width - 1;
        frame.render_widget(sign.fg(ACCENT).bold(), Rect::new(x, y, 1, 1));
    };
    if first > 0 {
        mark("↑", area.y);
    }
    if first + height < total {
        mark("↓", area.y + area.height - 1);
    }
}

fn push_right<'a>(line: &mut Line<'a>, span: Span<'a>, width: usize) {
    let blank = width.saturating_sub(line.width() + span.width()).max(1);
    line.push_span(" ".repeat(blank));
    line.push_span(span);
}

fn clip(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_owned()
    } else {
        text.chars()
            .take(width.saturating_sub(1))
            .chain(['…'])
            .collect()
    }
}

/// Coupe ou complète à cette largeur, avec au moins une espace à la fin.
fn pad(text: &str, width: usize) -> String {
    format!("{:<width$}", clip(text, width - 1))
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    // Pas de guillemet ni de ponctuation seuls en bout de ligne.
    let text = text
        .replace("« ", "«\u{a0}")
        .replace(" »", "\u{a0}»")
        .replace(" :", "\u{a0}:")
        .replace(" ?", "\u{a0}?");
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let last = lines.last_mut().expect("jamais vide");
        if last.is_empty() {
            last.push_str(word);
        } else if last.chars().count() + 1 + word.chars().count() <= width {
            last.push(' ');
            last.push_str(word);
        } else {
            lines.push(word.to_owned());
        }
    }
    lines
}

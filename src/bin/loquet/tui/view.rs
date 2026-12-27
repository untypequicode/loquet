//! Le dessin. Seulement les couleurs du terminal : une couleur d'accent, et le rouge
//! pour ce qui est coupé, sensible ou refusé. Chaque couleur double un mot ou un signe.

use loquet::protocol::{
    Access, CatalogEntry, Device, Direction, Opening, Origin, Scope, TunnelState,
};
use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Constraint, Layout, Rect, Size},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use super::{
    app::{App, Field, Menu, Modal, OpenForm, Page, Purpose, Time},
    board::{Entry, State, reach_name, scope_name, target_name},
    form::{Form, Input, Kind},
    text::{fill, foreign},
};
use crate::{phone::Shown, relay, vpn};

const MIN: Size = Size::new(40, 12);
/// En dessous, un seul volet à la fois.
const TWO_PANES: u16 = 72;
/// À partir de là, membres et autorisations côte à côte.
const TWO_COLUMNS: u16 = 108;
/// « ouvert, jusqu'au redémarrage »
const STATUS: usize = 29;

/// La première ligne du code d'une invitation.
pub const CODE_ROW: u16 = 2;

const ACCENT: Color = Color::Magenta;
const ALERT: Color = Color::Red;

pub fn is_tiny(size: Size) -> bool {
    size.width < MIN.width || size.height < MIN.height
}

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if is_tiny(area.as_size()) {
        tiny(frame, app, area);
    } else {
        match app.modals.last() {
            Some(Modal::Code {
                member,
                code,
                only_known,
            }) => code_screen(frame, app, (member, code, *only_known), area),
            Some(Modal::Phone { shown, .. }) => phone_screen(frame, shown, area),
            _ => full(frame, app, area),
        }
    }
    disarm(frame.buffer_mut());
}

/// Un nom choisi ailleurs ne doit ni commander le terminal, ni inverser le sens du
/// texte pour en imiter un autre.
fn disarm(buffer: &mut Buffer) {
    let is_harmful = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}')
    };
    for cell in &mut buffer.content {
        if cell.symbol().contains(is_harmful) {
            cell.set_symbol("?");
        }
    }
}

/// Le code affiché seul, s'il y en a un.
pub fn shown_code(app: &App, size: Size) -> Option<&str> {
    match app.modals.last() {
        Some(Modal::Code { code, .. }) if !is_tiny(size) => Some(code),
        _ => None,
    }
}

/// Sans cadre et sur toute la largeur : la souris le copie d'un seul tenant.
fn code_screen(
    frame: &mut Frame,
    app: &App,
    (member, code, only_known): (&str, &str, bool),
    area: Rect,
) {
    let texts = app.texts();
    let width = area.width as usize;
    let mut lines = vec![Line::from(clip(&fill(texts.code_title, &[member]), width)).bold()];
    lines.resize(CODE_ROW as usize, Line::default());
    // Le code n'a que des lettres simples, d'une colonne chacune.
    let letters: Vec<char> = code.chars().collect();
    let rows = letters.chunks(width);
    lines.extend(rows.map(|row| Line::from(row.iter().collect::<String>())));
    lines.push(Line::default());
    let mut paragraph = |text: &str| lines.extend(wrap(text, width).into_iter().map(Line::from));
    paragraph(texts.code_copy);
    paragraph(&fill(texts.code_give, &[member]));
    if only_known {
        paragraph(app.messages.only_known);
    }
    paragraph(texts.code_after);
    // La touche reste visible, quitte à couper le texte.
    lines.truncate(area.height as usize - 1);
    lines.push(hints(&[(texts.key_enter, texts.erase)], ""));
    frame.render_widget(Paragraph::new(lines), area);
}

fn phone_screen(frame: &mut Frame, shown: &Shown, area: Rect) {
    let width = area.width as usize;
    let lines = |text: &str| -> Vec<Line<'static>> {
        let paragraphs = text.lines().flat_map(|text| wrap(text, width));
        paragraphs.map(Line::from).collect()
    };
    let scan = lines(&shown.scan);
    let text = scan.len();
    if shown.columns() > width || shown.rows(text) > area.height as usize {
        frame.render_widget(Paragraph::new(lines(&shown.too_small(text))), area);
        return;
    }
    frame.render_widget(Paragraph::new(scan), area);
    let code = shown.code.iter().map(|line| Line::from(line.as_str()));
    let place = Rect {
        y: area.y + text as u16,
        width: shown.columns() as u16,
        height: shown.code.len() as u16,
        ..area
    };
    let ink = Style::new()
        .fg(Color::Rgb(0, 0, 0))
        .bg(Color::Rgb(255, 255, 255));
    frame.render_widget(Paragraph::new(code.collect::<Vec<_>>()).style(ink), place);
}

fn full(frame: &mut Frame, app: &App, area: Rect) {
    let texts = app.texts();
    let short = area.height < 18;
    let width = area.width as usize - 2;
    let mut notice = notice(app, width);
    // Une longue explication ne doit pas cacher les groupes.
    notice.truncate((area.height as usize / 3).max(3));
    let keys = footer(app, width, short);
    let [top, cut, _, body, message, bottom] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(u16::from(app.board.lockdown)),
        Constraint::Length(u16::from(!short)),
        Constraint::Fill(1),
        Constraint::Length(notice.len() as u16),
        Constraint::Length(keys.len() as u16),
    ])
    .areas(area);

    let mut header = Line::from("Loquet".bold());
    let clock = jiff::ZonedDateTime::now().strftime("%H:%M").to_string();
    if let Some(tunnel) = &app.board.tunnel {
        let state = vpn::short_state(tunnel.state, app.messages);
        let room = width.saturating_sub(16 + text_width(state));
        let text = format!("  ⇄ {} · {state}", clip(&tunnel.link, room));
        header.push_span(match tunnel.state {
            TunnelState::Blocked | TunnelState::Direct => text.fg(ALERT).bold(),
            _ => text.fg(ACCENT),
        });
    }
    push_right(&mut header, clock.into(), width);
    frame.render_widget(header, inset(top));
    if app.board.lockdown {
        let text = if text_width(texts.banner) <= width {
            texts.banner
        } else {
            texts.banner_short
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
        width: area.width.saturating_sub(2),
        ..area
    }
}

/// Sous la taille minimale : seulement la coupure et la sortie.
fn tiny(frame: &mut Frame, app: &App, area: Rect) {
    let texts = app.texts();
    let state = if app.board.lockdown {
        texts.too_small_cut
    } else {
        texts.too_small_ok
    };
    let failure = app.notice.as_ref().filter(|notice| notice.is_error);
    let text = if let Some(Modal::Cut) = app.modals.last() {
        texts.too_small_question.to_owned()
    } else if app.password_wait().is_some() {
        format!("{state} {}", texts.too_small_password)
    } else if let Some(notice) = failure {
        format!("{state} {}", notice.text)
    } else {
        let size = |size: Size| format!("{}×{}", size.width, size.height);
        let sizes = [size(area.as_size()), size(MIN)];
        let too_small = fill(texts.too_small, &[&sizes[0], &sizes[1]]);
        format!("{state} {too_small}")
    };
    let lines: Vec<Line> = wrap(&text, area.width as usize)
        .into_iter()
        .map(Line::from)
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

// ---- Volet de gauche

fn list(frame: &mut Frame, app: &App, area: Rect) {
    let (texts, messages) = (app.texts(), app.messages);
    let width = area.width as usize;
    let mut lines = vec![section(texts.groups, "", width)];
    if app.board.entries.is_empty() {
        lines.push(Line::from(messages.no_groups));
    }
    for (index, entry) in app.board.entries.iter().enumerate() {
        let state = entry.state(app.board.lockdown);
        let right = match state {
            State::Cut => texts.cut.to_owned(),
            State::Off if entry.group.permanent => messages.closed.to_owned(),
            State::Off => messages.off.to_owned(),
            _ if entry.is_own => texts.always.to_owned(),
            _ if entry.always_open => messages.permanent.to_owned(),
            _ => soonest(app, entry),
        };
        let names = width.saturating_sub(6 + text_width(&right));
        let name = clip(&entry.group.name, names);
        let mut line = Line::from(vec![sign(state), " ".into(), name.into()]);
        push_right(&mut line, right.into(), width - 3);
        lines.push(row(line, index == app.entry, !app.in_detail, width));
    }
    let mut selected = app.entry + 1;
    if usize::from(area.height) > lines.len() + 4 {
        lines.push(Line::default());
        selected += usize::from(app.current().is_none());
    }
    for (index, name, count) in [
        (0, texts.shares_page, app.board.shares.len()),
        (1, texts.services_page, app.board.services.len()),
        (2, texts.links_page, app.board.links.len()),
        (3, texts.relays_page, app.board.relays.len()),
    ] {
        let mut line = Line::from(name);
        push_right(&mut line, count.to_string().into(), width - 3);
        let is_chosen = app.entry == app.board.entries.len() + index;
        lines.push(row(line, is_chosen, !app.in_detail, width));
    }
    scroll(frame, area, lines, selected);
}

/// Le temps de l'ouverture du groupe entier, sinon de la première à se terminer.
fn soonest(app: &App, entry: &Entry) -> String {
    let first = match entry.whole() {
        Some(whole) => whole.seconds_left,
        None => {
            let openings = entry.group.openings.iter();
            openings.filter_map(|opening| opening.seconds_left).min()
        }
    };
    short_time(app, first)
}

// ---- Volet de droite

fn detail(frame: &mut Frame, app: &App, area: Rect) {
    if app.page() == Page::Relays {
        relays(frame, app, area);
        return;
    }
    let Some(entry) = app.current() else {
        catalog(frame, app, area);
        return;
    };
    let (texts, messages) = (app.texts(), app.messages);
    let width = area.width as usize;
    let state = entry.state(app.board.lockdown);
    let mut described = match state {
        State::Cut => texts.cut,
        State::Open if entry.is_own => texts.always_open,
        State::Open => messages.open,
        State::Partly => messages.partly_open,
        State::Off if entry.group.permanent => messages.closed,
        State::Off => messages.off,
    }
    .to_owned();
    if let Some(whole) = entry.whole() {
        described += &format!(", {}", left(app, whole));
    }
    let names = width.saturating_sub(4 + text_width(&described));
    let title = Line::from(vec![
        sign(state),
        " ".into(),
        clip(&entry.group.name, names).bold(),
        "  ".into(),
        described.into(),
    ]);
    let link = entry.group.link.as_deref().unwrap_or(texts.no_link);
    let kind = if entry.is_own {
        texts.own_devices_note.to_owned()
    } else if !entry.group.permanent {
        fill(texts.restricted_group, &[link])
    } else if width >= 70 {
        fill(texts.permanent_group, &[link])
    } else {
        texts.permanent_group_short.to_owned()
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
    if area.width >= TWO_COLUMNS {
        let [members, _, permissions] = Layout::horizontal([
            Constraint::Max(76),
            Constraint::Length(3),
            Constraint::Max(60),
        ])
        .areas(rest);
        let (lines, at) = member_lines(app, entry, members.width as usize);
        scroll(frame, members, lines, at);
        let (lines, at) = permission_lines(app, entry, permissions.width as usize, true);
        scroll(frame, permissions, lines, at);
    } else {
        let spaced = gap == 1;
        let (mut lines, at) = member_lines(app, entry, width);
        let (more, more_at) = permission_lines(app, entry, width, spaced);
        if spaced {
            lines.push(Line::default());
        }
        let selected = if app.row < entry.group.members.len() {
            at
        } else {
            lines.len() + more_at
        };
        lines.extend(more);
        scroll(frame, rest, lines, selected);
    }
}

/// Les partages, les services ou les liens.
fn catalog(frame: &mut Frame, app: &App, area: Rect) {
    let (texts, messages) = (app.texts(), app.messages);
    let width = area.width as usize;
    let origin = |origin: Origin| match origin {
        Origin::Owner => texts.from_owner,
        Origin::Nixos => texts.from_nixos,
        Origin::Builtin => texts.from_loquet,
    };
    let mut lines = Vec::new();
    let (title, note, none) = if app.page() == Page::Shares {
        lines = share_lines(app, width);
        (texts.shares, texts.shares_note, messages.no_shares)
    } else if app.page() == Page::Services {
        let services = &app.board.services;
        let names = services.iter().map(|entry| entry.service.name.as_str());
        let names = column(names, 14, width / 3);
        for CatalogEntry {
            service,
            origin: from,
        } in services
        {
            let from = origin(*from);
            let warning = if service.sensitive {
                texts.sensitive
            } else {
                ""
            };
            let end = text_width(from) + 2 + text_width(texts.sensitive);
            let room = width.saturating_sub(5 + names + end);
            let ports = crate::describe_ranges(&service.tcp, &service.udp).join(", ");
            let mut line = Line::from(vec![
                pad(&service.name, names).into(),
                clip(&ports, room).dim(),
            ]);
            push_right(
                &mut line,
                warning.fg(ALERT),
                width.saturating_sub(5 + text_width(from)),
            );
            push_right(&mut line, from.dim(), width - 3);
            lines.push(line);
        }
        (texts.services, texts.services_note, messages.nothing)
    } else {
        let links = &app.board.links;
        let names = column(links.iter().map(|link| link.name.as_str()), 14, width / 3);
        for link in links {
            let from = if link.in_nixos {
                texts.from_nixos
            } else {
                texts.imported
            };
            let room = width.saturating_sub(6 + names + text_width(from));
            let mut details = format!("{} · {}", crate::join(&link.addresses), link.end());
            if link.relay {
                details += &format!(" · {}", messages.relay);
            }
            if let Some(tunnel) = link.full_tunnel.as_ref()
                && tunnel.state != TunnelState::Off
            {
                let state = vpn::short_state(tunnel.state, messages);
                details = format!("⇄ {state} · {details}");
            }
            let mut away = app.board.away.iter();
            if let Some(away) = away.find(|away| away.link == link.name) {
                details = format!("{} · {details}", vpn::away_state(away, messages));
            }
            let mut line = Line::from(vec![
                pad(&link.name, names).into(),
                clip(&details, room).dim(),
            ]);
            push_right(&mut line, from.dim(), width - 3);
            lines.push(line);
        }
        (texts.links, texts.links_note, messages.no_links)
    };
    if lines.is_empty() {
        lines.push(Line::from(none).dim());
    }
    let choosable = |index: usize, line| row(line, app.in_detail && app.row == index, true, width);
    let mut all = vec![section(title, note, width)];
    let lines = lines.into_iter().enumerate();
    all.extend(lines.map(|(index, line)| choosable(index, line)));
    let mut selected = app.row + 1;
    if app.page() == Page::Links && !app.board.shared.is_empty() {
        all.push(Line::default());
        all.push(section(texts.shared, texts.shared_note, width));
        let first = app.board.links.len();
        if app.row >= first {
            selected = all.len() + app.row - first;
        }
        let shared = shared_lines(app, width).into_iter().enumerate();
        all.extend(shared.map(|(index, line)| choosable(first + index, line)));
    }
    scroll(frame, area, all, selected);
}

/// Chaque relais, ceux qu'il joint, et ceux dont on attend la réponse.
fn relays(frame: &mut Frame, app: &App, area: Rect) {
    let (texts, messages) = (app.texts(), app.messages);
    let width = area.width as usize;
    let mut lines = vec![section(texts.relays, texts.relays_note, width)];
    if app.board.relays.is_empty() {
        let none = wrap(texts.no_relays_yet, width).into_iter();
        lines.extend(none.map(|line| Line::from(line).dim()));
    }
    // Ses lignes sont celles de `App::relay_rows`, les autres ne se choisissent pas.
    let (mut index, mut selected) = (0, 0);
    let names = app.board.relays.iter().map(|relay| relay.link.as_str());
    let names = column(names, 10, width / 3);
    for relay in &app.board.relays {
        let mut choosable = |lines: &mut Vec<Line<'static>>, line| {
            let is_chosen = app.in_detail && app.row == index;
            if is_chosen {
                selected = lines.len();
            }
            index += 1;
            lines.push(row(line, is_chosen, true, width));
        };
        let address = relay.address.map(|address| address.to_string());
        let mut details = vec![address.unwrap_or_default(), relay.endpoint.clone()];
        if relay.admin {
            details.insert(0, messages.may_invite.to_owned());
        }
        let line = Line::from(vec![
            pad(&relay.link, names).into(),
            clip(&details.join(" · "), width.saturating_sub(2 + names)).dim(),
        ]);
        choosable(&mut lines, line);
        for (member, device) in &relay.members {
            let line = clip(&format!("    {member}: {device}"), width);
            lines.push(Line::from(line).dim());
        }
        let invited = relay.invited.iter();
        let invited = invited.map(|guest| relay::describe_invited(guest, messages));
        let joining = relay.joining.iter();
        let joining = joining.map(|guest| relay::describe_joining(guest, messages));
        for guest in invited.chain(joining) {
            let line = Line::from(format!("  {}", clip(&guest, width.saturating_sub(4))));
            choosable(&mut lines, line);
        }
        if relay.to_separate > 0 {
            let count = relay.to_separate.to_string();
            let line = messages.to_separate.replace("{}", &count);
            lines.push(Line::from(clip(&format!("    {line}"), width)).dim());
        }
    }
    scroll(frame, area, lines, selected);
}

/// Ce qui est partagé, avec qui, encore combien de temps, puis à quelle adresse.
fn share_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let shares = &app.board.shares;
    let with: Vec<String> = shares
        .iter()
        .map(|share| crate::share::with(&share.with, app.messages))
        .collect();
    let names = column(shares.iter().map(crate::share::name), 9, width / 3);
    let with_width = column(with.iter().map(String::as_str), 4, width / 4);
    let lines = shares.iter().zip(&with).map(|(share, with)| {
        let time = match share.active {
            true => short_time(app, Some(share.seconds_left)),
            false => app.texts().cut.to_owned(),
        };
        let room = width.saturating_sub(4 + names + with_width + 12);
        let url = share.urls.first().map_or("", String::as_str);
        Line::from(vec![
            pad(crate::share::name(share), names).into(),
            pad(with, with_width).into(),
            pad(&time, 12).into(),
            clip(url, room).dim(),
        ])
    });
    lines.collect()
}

/// Le nom, l'adresse, puis le compte : ce qu'un inconnu choisit reste dans sa colonne.
fn shared_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let shared = &app.board.shared;
    let names: Vec<String> = shared.iter().map(|shared| foreign(&shared.name)).collect();
    let addresses: Vec<String> = shared
        .iter()
        .map(|shared| shared.addresses.first().map(ToString::to_string))
        .map(Option::unwrap_or_default)
        .collect();
    let name_width = column(names.iter().map(String::as_str), 14, width / 3);
    let address_width = column(addresses.iter().map(String::as_str), 14, 40);
    let room = width.saturating_sub(4 + name_width + address_width);
    let rows = names.iter().zip(&addresses).zip(shared);
    rows.map(|((name, address), shared)| {
        let account = shared.account.as_deref().map(foreign).unwrap_or_default();
        Line::from(vec![
            pad(name, name_width).dim(),
            pad(address, address_width).dim(),
            clip(&account, room).dim(),
        ])
    })
    .collect()
}

fn member_lines(app: &App, entry: &Entry, width: usize) -> (Vec<Line<'static>>, usize) {
    let texts = app.texts();
    let members = &entry.group.members;
    let (title, none) = if entry.is_own {
        (texts.devices, app.messages.no_devices)
    } else {
        (texts.members, app.messages.nothing)
    };
    let mut lines = vec![section(title, "", width)];
    if members.is_empty() {
        lines.push(Line::from(format!("  {none}")).dim());
    }
    let names = column(members.iter().map(|m| m.name.as_str()), 9, width / 3);
    let devices = width.saturating_sub(5 + names + STATUS);
    for (index, member) in members.iter().enumerate() {
        let (sign, status) = member_state(app, entry, &member.name);
        let mut spans = vec![sign, " ".into(), pad(&member.name, names).into()];
        if devices >= 10 {
            let name = |device: &Device| match device.tailscale {
                Some(_) => fill(texts.by_tailscale, &[&device.name]),
                None => device.name.clone(),
            };
            let names: Vec<String> = member.devices.iter().map(name).collect();
            let list = if entry.is_own {
                crate::join(&member.devices[0].addresses)
            } else if names.is_empty() {
                app.messages.no_devices.to_owned()
            } else {
                names.join(", ")
            };
            spans.push(pad(&list, devices).dim());
        }
        let room = width.saturating_sub(4 + names).min(STATUS);
        spans.push(clip(&status, room).into());
        let chosen = app.in_detail && app.row == index;
        lines.push(row(Line::from(spans), chosen, true, width));
    }
    let conflicts = app.board.conflicts.iter();
    let is_here = |name: &str| !entry.is_own && members.iter().any(|m| m.name == name);
    let conflicts = conflicts.filter(|(name, _)| is_here(name));
    let mut warnings: Vec<String> = conflicts.map(|(_, text)| text.clone()).collect();
    for member in members {
        let missing = member.devices.iter().filter(|device| {
            let tailscale = device.tailscale.as_ref();
            tailscale.is_some_and(|tailscale| tailscale.addresses.is_empty())
        });
        warnings.extend(
            missing.map(|device| fill(texts.missing_device, &[&device.name, &member.name])),
        );
    }
    if entry.also_in_nixos {
        warnings.push(app.messages.also_in_nixos.to_owned());
    }
    for warning in warnings {
        let text = wrap(&format!("▲ {warning}"), width);
        lines.extend(text.into_iter().map(|line| Line::from(line).fg(ALERT)));
    }
    (lines, app.row + 1)
}

/// `spaced` : une ligne vide entre les deux sens.
fn permission_lines(
    app: &App,
    entry: &Entry,
    width: usize,
    spaced: bool,
) -> (Vec<Line<'static>>, usize) {
    let (texts, messages) = (app.texts(), app.messages);
    let name = |scope: &Scope| {
        let reach = scope.permission.as_ref();
        reach.map(|reach| target_name(&reach.target, messages.everything))
    };
    let all: Vec<String> = entry
        .permissions
        .iter()
        .map(|permission| name(&permission.scope).unwrap_or_default())
        .collect();
    let names = column(all.iter().map(String::as_str), 14, width / 2);
    let mut lines = Vec::new();
    let mut selected = 0;
    for (direction, title, note) in [
        (Direction::Incoming, texts.incoming, texts.incoming_note),
        (Direction::Outgoing, texts.outgoing, texts.outgoing_note),
    ] {
        if direction == Direction::Outgoing && spaced {
            lines.push(Line::default());
        }
        lines.push(section(title, note, width));
        let before = lines.len();
        for (index, permission) in entry.permissions.iter().enumerate() {
            let reach = permission.scope.permission.as_ref();
            if reach.is_none_or(|reach| reach.direction != direction) {
                continue;
            }
            let mut details = permission.ports.clone();
            if let Some(member) = &permission.scope.member {
                if !details.is_empty() {
                    details += "  ";
                }
                details += &fill(texts.only, &[member]);
            }
            let warning = if permission.sensitive.is_empty() {
                ""
            } else {
                texts.sensitive
            };
            let end = width.min(56) - 3;
            let room = end.saturating_sub(3 + names + text_width(warning));
            let mut line = Line::from(vec![
                sign(entry.permission_state(permission, app.board.lockdown)),
                " ".into(),
                pad(&all[index], names).into(),
                clip(&details, room).into(),
            ]);
            if !warning.is_empty() {
                push_right(&mut line, warning.fg(ALERT), end);
            }
            let at = entry.group.members.len() + index;
            if app.row == at {
                selected = lines.len();
            }
            lines.push(row(line, app.in_detail && app.row == at, true, width));
        }
        if lines.len() == before {
            lines.push(Line::from(format!("  {}", messages.nothing)).dim());
        }
    }
    (lines, selected)
}

// ---- États

fn sign(state: State) -> Span<'static> {
    match state {
        State::Cut => "■".fg(ALERT),
        State::Open => "●".fg(ACCENT),
        State::Partly => "◐".fg(ACCENT),
        State::Off => "○".into(),
    }
}

fn member_state(app: &App, entry: &Entry, member: &str) -> (Span<'static>, String) {
    let (texts, messages) = (app.texts(), app.messages);
    let state = entry.state(app.board.lockdown);
    match state {
        State::Cut => return (sign(state), texts.cut.to_owned()),
        State::Open => return (sign(state), messages.open.to_owned()),
        State::Off => return (sign(state), String::new()),
        State::Partly => {}
    }
    let is_for = |opening: &&Opening| {
        let only = opening.scope.member.as_deref();
        only.is_none_or(|only| only == member)
    };
    let mine: Vec<&Opening> = entry.group.openings.iter().filter(is_for).collect();
    if let Some(full) = mine.iter().find(|o| o.scope.permission.is_none()) {
        let status = format!("{}, {}", messages.open, left(app, full));
        return (sign(State::Open), status);
    }
    match mine[..] {
        [] => (sign(State::Off), texts.blocked.to_owned()),
        [one] => {
            let reach = one.scope.permission.as_ref();
            let name = reach.map(|reach| reach_name(reach, messages));
            let time = short_time(app, one.seconds_left);
            (
                sign(State::Partly),
                format!("{}, {time}", name.unwrap_or_default()),
            )
        }
        _ => {
            let count = mine.len().to_string();
            (sign(State::Partly), fill(texts.permissions, &[&count]))
        }
    }
}

fn left(app: &App, opening: &Opening) -> String {
    match opening.seconds_left {
        None => app.messages.until_reboot.to_owned(),
        Some(seconds) => long_time(app, seconds),
    }
}

fn long_time(app: &App, seconds: u64) -> String {
    let (hours, minutes, rest) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match (hours, minutes) {
        (0, 0) => format!("{rest} s"),
        (0, _) => format!("{minutes} min {rest:02} s"),
        (1..24, _) => format!("{hours} h {minutes:02} min {rest:02} s"),
        _ => {
            let (days, hours, day) = (hours / 24, hours % 24, app.messages.day);
            format!("{days} {day} {hours} h {minutes:02} min")
        }
    }
}

/// Sans les secondes, sauf dans les cinq dernières minutes.
fn short_time(app: &App, seconds: Option<u64>) -> String {
    let Some(seconds) = seconds else {
        return app.texts().reboot.to_owned();
    };
    match seconds {
        0..=300 => long_time(app, seconds),
        301..3600 => format!("{} min", seconds / 60),
        3600..86400 => format!("{} h {:02}", seconds / 3600, seconds / 60 % 60),
        _ => {
            let (days, hours, day) = (seconds / 86400, seconds / 3600 % 24, app.messages.day);
            format!("{days} {day} {hours} h")
        }
    }
}

// ---- Bas de l'écran

fn notice(app: &App, width: usize) -> Vec<Line<'static>> {
    let texts = app.texts();
    let mut messages = Vec::new();
    if let Some(explanation) = &app.outdated {
        messages.push((true, explanation.as_str()));
    }
    if let Some(purpose) = app.password_wait() {
        let text = match purpose {
            Purpose::Lift => texts.password_to_lift,
            _ => texts.password_elsewhere,
        };
        messages.push((false, text));
    }
    if let Some(notice) = &app.notice {
        messages.push((notice.is_error, notice.text.as_str()));
    }
    let mut lines = Vec::new();
    for (is_error, text) in messages {
        let text = if is_error {
            fill(texts.error, &[text])
        } else {
            text.to_owned()
        };
        let wrapped = wrap(&text, width.min(110) - 2).into_iter().enumerate();
        lines.extend(wrapped.map(|(i, text)| {
            let sign = match (i, is_error) {
                (0, true) => "✗ ".fg(ALERT).bold(),
                (0, false) => "› ".fg(ACCENT).bold(),
                _ => "  ".into(),
            };
            Line::from(vec![sign, text.into()])
        }));
    }
    if lines.is_empty() {
        lines.push(Line::default());
    }
    lines
}

fn footer(app: &App, width: usize, short: bool) -> Vec<Line<'static>> {
    let texts = app.texts();
    let locked = app.board.lockdown;
    if short {
        let cut = if locked {
            texts.lift_short
        } else {
            texts.cut_short
        };
        let manage = [
            ("a", texts.add),
            ("m", texts.modify),
            ("s", texts.remove),
            ("t", texts.test),
            ("p", texts.share),
        ];
        let mut keys = vec![
            ("o", texts.open),
            ("f", texts.close),
            ("!", cut),
            ("?", texts.help),
        ];
        // L'aide les donne aussi.
        keys.splice(2..2, manage);
        let mut line = hints(&keys, "  ");
        if line.width() > width {
            keys.drain(2..7);
            line = hints(&keys, "  ");
        }
        return vec![line];
    }
    let scope = app.target();
    let entry = app.current().filter(|entry| !entry.is_own);
    let open = entry.map(|entry| {
        let target = if app.in_detail {
            scope_name(&scope, app.messages)
        } else {
            entry.group.name.clone()
        };
        let verb = if entry.extendable(&scope).is_some() {
            texts.extend
        } else {
            texts.open
        };
        fill(texts.open_target, &[verb, &clip(&target, 24)])
    });
    let mut first = Vec::new();
    if let Some(open) = &open
        && !locked
    {
        first = vec![("o", open.as_str()), ("f", texts.close)];
    }
    if app.page() == Page::Shares && app.in_detail {
        first = vec![("o", texts.extend), ("f", texts.stop)];
    }
    first.push(("p", texts.share));
    first.extend([
        ("a", texts.add),
        ("m", texts.modify),
        ("s", texts.remove),
        ("t", texts.test),
    ]);
    if app.board.tunnels().next().is_some() {
        first.push(("v", texts.tunnel));
    }
    let movement = if app.in_detail {
        [("↑↓", texts.choose), ("←", texts.to_groups)]
    } else {
        [("↑↓", texts.choose), ("→", texts.detail)]
    };
    let cut = if locked { texts.lift } else { texts.cut_all };
    let mut second = vec![("!", cut), ("?", texts.help), ("q", texts.quit)];
    second.splice(0..0, movement.into_iter().filter(|_| width >= 70));
    let mut lines = wrap_hints(&first, width);
    lines.extend(wrap_hints(&second, width));
    lines
}

fn wrap_hints(keys: &[(&str, &str)], width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut start = 0;
    for end in 1..=keys.len() {
        if end == keys.len() || hints(&keys[start..=end], "   ").width() > width {
            lines.push(hints(&keys[start..end], "   "));
            start = end;
        }
    }
    lines
}

fn hints(keys: &[(&str, &str)], gap: &'static str) -> Line<'static> {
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
    let texts = app.texts();
    let screen = frame.area();
    // Pleine largeur à 80 colonnes : pas de bouts d'écran sur les bords.
    let width = if screen.width <= 84 { screen.width } else { 76 };
    let inner = width as usize - 4;
    let plain = |text: &str| -> Vec<Line<'static>> {
        wrap(text, inner).into_iter().map(Line::from).collect()
    };
    let (mut title, mut lines, mut keys): (String, Vec<Line>, Vec<(&str, &str)>) = match modal {
        Modal::Open(form) => {
            let Some(entry) = app.entry_named(&form.group) else {
                return;
            };
            let (title, verb) = if form.extends.is_some() {
                (texts.extend_title, texts.extend)
            } else {
                (texts.open_title, texts.open)
            };
            (
                fill(title, &[&clip(&form.group, inner / 2)]),
                open_form(app, entry, form, inner),
                vec![
                    (texts.key_enter, verb),
                    ("↑↓←→", texts.change),
                    (texts.key_escape, texts.cancel),
                ],
            )
        }
        Modal::Cut => {
            let mut lines = plain(texts.cut_question);
            lines.push(Line::default());
            lines.extend(plain(texts.cut_consequences));
            let mut keys = vec![
                (texts.key_enter, texts.cut_everything),
                (texts.key_escape, texts.cancel),
            ];
            if app.takes_text() {
                keys.push(("Tab", texts.write_bang));
            }
            (texts.cut_title.to_owned(), lines, keys)
        }
        Modal::Menu(menu) => (
            menu.title.clone(),
            menu_lines(menu, texts.sensitive, inner, screen.height as usize - 4),
            vec![
                (texts.key_enter, texts.choose_this),
                ("↑↓", texts.change),
                (texts.key_escape, texts.cancel),
            ],
        ),
        Modal::Form(form) => {
            let mut keys = vec![(texts.key_enter, texts.validate)];
            if form.fields.len() > 1 {
                keys.push(("Tab", texts.next_field));
            }
            keys.push((texts.key_escape, texts.cancel));
            (form.title.clone(), form_lines(app, form, inner), keys)
        }
        Modal::Confirm(confirm) => (
            confirm.title.clone(),
            confirm.lines.iter().flat_map(|line| plain(line)).collect(),
            vec![
                (texts.key_enter, confirm.verb),
                (texts.key_escape, confirm.escape),
            ],
        ),
        Modal::Waiting { may_go_on, .. } => {
            let mut lines = plain(texts.waiting);
            let mut keys = vec![(texts.key_escape, texts.cancel)];
            if *may_go_on {
                lines.extend(plain(texts.waiting_join));
                keys.insert(0, (texts.key_enter, texts.go_on));
            }
            (texts.waiting_title.to_owned(), lines, keys)
        }
        // Seuls à l'écran : voir `draw`.
        Modal::Code { .. } | Modal::Phone { .. } => return,
        Modal::Message { title, lines } => (
            title.clone(),
            lines.iter().flat_map(|line| plain(line)).collect(),
            vec![(texts.key_enter, texts.understood)],
        ),
        Modal::Help => {
            let mut lines: Vec<Line> = texts
                .help_keys
                .iter()
                .map(|(key, text)| Line::from(vec![pad(key, 8).fg(ACCENT).bold(), (*text).into()]))
                .collect();
            lines.push(Line::default());
            let mut legend = Line::default();
            for (state, name) in [
                (State::Open, texts.legend_open),
                (State::Partly, texts.legend_partly),
                (State::Off, texts.legend_closed),
                (State::Cut, texts.legend_cut),
            ] {
                legend.push_span(sign(state));
                legend.push_span(format!(" {name}  "));
            }
            lines.push(legend);
            let keys = vec![(texts.key_escape, texts.back)];
            (texts.help_title.to_owned(), lines, keys)
        }
    };
    if app.board.lockdown {
        // Dans une petite fenêtre, le bandeau est caché.
        title += &format!(" · ■ {}", texts.cut.to_uppercase());
    }
    let is_narrow = inner < 46;
    if is_narrow {
        keys.retain(|(_, label)| *label != texts.change);
    }
    lines.push(Line::default());
    let per_line = if is_narrow { 2 } else { keys.len() };
    lines.extend(keys.chunks(per_line).map(|keys| hints(keys, "   ")));
    if lines.len() + 2 > screen.height as usize {
        lines.retain(|line| line.width() > 0);
    }
    // Les touches restent visibles, quitte à couper le texte.
    let room = screen.height as usize - 2;
    if lines.len() > room {
        let kept = room - keys.len().div_ceil(per_line);
        lines.drain(kept..kept + lines.len() - room);
        lines[kept - 1] = Line::from("…");
    }
    let height = lines.len() as u16 + 2;
    let area = Rect {
        x: (screen.width - width) / 2,
        y: (screen.height - height) / 2,
        width,
        height,
    };
    let is_alert = matches!(modal, Modal::Cut);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(if is_alert { ALERT } else { ACCENT })
        .title(Line::from(format!(" {} ", clip(&title, inner))).bold());
    let content = inset(block.inner(area));
    frame.render_widget(Clear, area);
    frame.render_widget(block, area);
    frame.render_widget(Paragraph::new(lines), content);
}

fn menu_lines(
    menu: &Menu,
    sensitive: &'static str,
    width: usize,
    height: usize,
) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = menu
        .notes
        .iter()
        .flat_map(|note| wrap(note, width))
        .map(Line::from)
        .collect();
    // De quoi voir au moins trois choix sous une longue explication.
    let most = height.saturating_sub(1 + menu.items.len().min(3)).max(1);
    if lines.len() > most {
        lines.truncate(most);
        lines[most - 1] = Line::from("…");
    }
    if !lines.is_empty() {
        lines.push(Line::default());
    }
    // Un long catalogue défile autour du choix.
    let room = height.saturating_sub(lines.len()).max(1);
    let first = (menu.at + 1).saturating_sub(room);
    let labels = column(
        menu.items.iter().map(|item| item.label.as_str()),
        14,
        width / 2,
    );
    let items = menu.items.iter().enumerate().skip(first).take(room);
    lines.extend(items.map(|(index, item)| {
        let mut line = if item.detail.is_empty() {
            Line::from(clip(&item.label, width - 2))
        } else {
            let end = if item.is_sensitive {
                text_width(sensitive) + 1
            } else {
                0
            };
            Line::from(vec![
                pad(&item.label, labels).into(),
                clip(&item.detail, width.saturating_sub(2 + labels + end)).dim(),
            ])
        };
        if item.is_sensitive {
            push_right(&mut line, sensitive.fg(ALERT), width - 2);
        }
        row(line, index == menu.at, true, width)
    }));
    lines
}

fn form_lines(app: &App, form: &Form, width: usize) -> Vec<Line<'static>> {
    let texts = app.texts();
    let labels = column(form.fields.iter().map(|field| field.label), 8, 16);
    let room = width.saturating_sub(2 + labels);
    let mut lines = Vec::new();
    for (index, field) in form.fields.iter().enumerate() {
        let is_active = index == form.at;
        let mark = if is_active { "▸ " } else { "  " };
        let mut label = Span::from(pad(field.label, labels));
        if is_active {
            label = label.bold();
        }
        let mut spans = vec![mark.fg(ACCENT).bold(), label];
        match &field.input {
            Input::Choice { options, at } => {
                let text = clip(&options[*at], room.saturating_sub(4));
                spans.extend(["‹ ".fg(ACCENT), text.into(), " ›".fg(ACCENT)]);
            }
            Input::Text(line) => {
                let (before, after) = line.parts();
                if is_active {
                    // La fin du texte reste visible pendant qu'on l'écrit.
                    let mut shown = before;
                    while text_width(shown) + 1 > room {
                        let mut letters = shown.chars();
                        letters.next();
                        shown = letters.as_str();
                    }
                    let mut after = after.chars();
                    let under = after.next().map_or(" ".to_owned(), String::from);
                    let left = room.saturating_sub(text_width(shown) + text_width(&under));
                    spans.push(shown.to_owned().into());
                    spans.push(under.reversed());
                    if before.is_empty() && line.parts().1.is_empty() {
                        spans.push(format!(" {}", clip(field.hint, left.saturating_sub(1))).dim());
                    } else if left > 0 {
                        spans.push(clip(after.as_str(), left).into());
                    }
                } else if before.is_empty() && after.is_empty() {
                    spans.push(clip(field.hint, room).dim());
                } else {
                    spans.push(clip(&format!("{before}{after}"), room).into());
                }
            }
        }
        lines.push(Line::from(spans));
    }

    let mut notes = form.notes.clone();
    if let Some(shared) = form.shared() {
        let account = shared.account.as_deref().map(foreign);
        let account = account.as_deref().unwrap_or(texts.unknown_account);
        let addresses = fill(texts.shared_addresses, &[&crate::join(&shared.addresses)]);
        notes.splice(0..0, [fill(texts.account, &[account]), addresses]);
    }
    if let Kind::Permission { group, .. } = &form.kind
        && !form.fields.is_empty()
        && form.direction() == Direction::Outgoing
        && form.only_member().is_none()
        && let Some(entry) = app.entry_named(group)
        && entry.group.outgoing == Access::All
    {
        notes.push(texts.first_outgoing.to_owned());
    }
    let preview = form.preview.as_ref();
    if preview.is_some_and(|preview| preview.password) {
        notes.push(texts.password_will_be_asked.to_owned());
    }
    let mut paragraph = |text: &str, style: Style| {
        let wrapped = wrap(text, width).into_iter();
        lines.extend(wrapped.map(|line| Line::from(line).style(style)));
    };
    paragraph("", Style::new());
    // Le plus important d'abord : une petite fenêtre coupe la fin.
    if let Some(error) = &form.error {
        paragraph(&format!("✗ {error}"), Style::from(ALERT).bold());
    }
    if let Some(preview) = preview
        && !preview.sensitive.is_empty()
    {
        let names = preview.sensitive.join(", ");
        paragraph(&fill(texts.sensitive_found, &[&names]), ALERT.into());
    }
    for note in &notes {
        paragraph(note, Style::new());
    }
    if form.takes_text() {
        let hint = if app.board.lockdown {
            texts.bang_hint_locked
        } else {
            texts.bang_hint
        };
        paragraph(hint, Style::new().dim());
    }
    lines
}

fn open_form(app: &App, entry: &Entry, form: &OpenForm, width: usize) -> Vec<Line<'static>> {
    let (texts, messages) = (app.texts(), app.messages);
    let label = |field, text: &str| {
        let is_active = form.field == field;
        let style = if is_active {
            Style::new().bold()
        } else {
            Style::new()
        };
        let mark = if is_active { "▸ " } else { "  " };
        vec![mark.fg(ACCENT).bold(), Span::styled(pad(text, 8), style)]
    };
    let spinner = |field, name: &str, text: &str| {
        let mut spans = label(field, name);
        let text = clip(text, width - 14);
        if form.extends.is_some() {
            spans.push(text.into());
        } else {
            spans.extend(["‹ ".fg(ACCENT), text.into(), " ›".fg(ACCENT)]);
        }
        Line::from(spans)
    };
    let who = form.scope.member.as_deref();
    let count = entry.choices(who).len().to_string();
    let what = match &form.scope.permission {
        Some(reach) => reach_name(reach, messages),
        None => fill(texts.all_permissions, &[&count]),
    };
    let mut lines = vec![
        spinner(Field::Member, texts.who, who.unwrap_or(texts.all_members)),
        spinner(Field::Permission, texts.what, &what),
    ];

    let mut line = Line::from(label(Field::Time, texts.time));
    for time in form.times(entry) {
        let is_chosen = *time == form.time;
        let text = match time {
            Time::HalfHour => "30 min".to_owned(),
            Time::TwoHours => "2 h".to_owned(),
            Time::Free if is_chosen => fill(texts.free_chosen, &[&form.free]),
            Time::Free => texts.free.to_owned(),
            Time::UntilReboot => messages.until_reboot.to_owned(),
        };
        let size = 4 + text_width(&text) + 2;
        if line.width() + size > width + 1 {
            lines.push(std::mem::replace(&mut line, Line::from(" ".repeat(10))));
        }
        line.push_span(if is_chosen { "(•) " } else { "( ) " });
        line.push_span(if is_chosen { text.bold() } else { text.into() });
        if is_chosen && *time == Time::Free {
            line.push_span(" ".reversed());
            line.push_span(" ");
        } else {
            line.push_span("  ");
        }
    }
    lines.push(line);
    lines.push(Line::default());

    // Dans une petite fenêtre, l'essentiel seulement.
    let is_narrow = width < 46;
    if !is_narrow || form.error.is_none() {
        for sentence in summary(app, entry, form, is_narrow) {
            lines.extend(wrap(&sentence, width).into_iter().map(Line::from));
        }
    }
    let sensitive = entry.sensitive(&form.scope);
    if !sensitive.is_empty() {
        let warning = if is_narrow {
            texts.sensitive_warning_short.to_owned()
        } else {
            fill(texts.sensitive_warning, &[&sensitive.join(", ")])
        };
        let warning = wrap(&warning, width).into_iter();
        lines.extend(warning.map(|line| Line::from(line).fg(ALERT)));
    }
    if let Some(error) = &form.error {
        let error = wrap(&format!("✗ {error}"), width).into_iter();
        lines.extend(error.map(|line| Line::from(line).fg(ALERT).bold()));
    }
    lines
}

/// Ce qui va se passer.
fn summary(app: &App, entry: &Entry, form: &OpenForm, is_narrow: bool) -> Vec<String> {
    let (texts, messages) = (app.texts(), app.messages);
    let end = app.end(form).unwrap_or_else(|| "…".to_owned());
    let who = form.scope.member.as_deref();
    let mut sentences = Vec::new();
    for (direction, for_one, for_all) in [
        (
            Direction::Incoming,
            texts.member_can_reach,
            texts.all_can_reach,
        ),
        (
            Direction::Outgoing,
            texts.pc_can_reach_member,
            texts.pc_can_reach_all,
        ),
    ] {
        let reaches = entry
            .within(&form.scope)
            // Celle d'un seul membre n'est pas pour tous.
            .filter(|p| p.scope.member.is_none() || p.scope.member.as_deref() == who)
            .filter_map(|p| p.scope.permission.as_ref());
        let names: Vec<String> = match &form.scope.permission {
            Some(reach) => vec![reach]
                .into_iter()
                .filter(|reach| reach.direction == direction)
                .map(|reach| target_name(&reach.target, messages.everything))
                .collect(),
            None => reaches
                .filter(|reach| reach.direction == direction)
                .map(|reach| target_name(&reach.target, messages.everything))
                .collect(),
        };
        if names.is_empty() {
            continue;
        }
        let names = names.join(", ");
        sentences.push(match who {
            Some(who) => fill(for_one, &[who, &names, &end]),
            None => fill(for_all, &[&names, &end]),
        });
        if is_narrow {
            break;
        }
    }
    if !is_narrow && who.is_some() && entry.group.members.len() > 1 {
        sentences.push(texts.others_unchanged.to_owned());
    }
    sentences
}

// ---- Outils

fn section(title: &'static str, note: &'static str, width: usize) -> Line<'static> {
    let mut line = Line::from(title.bold());
    if !note.is_empty() && text_width(title) + 2 + text_width(note) <= width {
        line.push_span("  ");
        line.push_span(note.dim());
    }
    line
}

/// Une ligne que l'on peut choisir. Choisie, elle porte `▸` et, si son volet a la
/// main, les couleurs inversées.
fn row(mut line: Line<'static>, is_chosen: bool, is_focused: bool, width: usize) -> Line<'static> {
    let mark = if is_chosen { "▸ " } else { "  " };
    line.spans.insert(0, mark.into());
    if !is_chosen {
        return line;
    }
    for span in &mut line.spans {
        span.style = Style::new();
    }
    let blank = width.saturating_sub(line.width());
    line.push_span(" ".repeat(blank));
    if is_focused {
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

fn push_right(line: &mut Line<'static>, span: Span<'static>, width: usize) {
    let blank = width.saturating_sub(line.width() + span.width()).max(1);
    line.push_span(" ".repeat(blank));
    line.push_span(span);
}

/// En colonnes du terminal : certains caractères en prennent deux.
fn text_width(text: &str) -> usize {
    Span::raw(text).width()
}

fn clip(text: &str, width: usize) -> String {
    if text_width(text) <= width {
        return text.to_owned();
    }
    let mut clipped = text.to_owned();
    while !clipped.is_empty() && text_width(&clipped) + 1 > width {
        clipped.pop();
    }
    clipped + "…"
}

/// Coupe ou complète à cette largeur, avec au moins une espace à la fin.
fn pad(text: &str, width: usize) -> String {
    let clipped = clip(text, width.saturating_sub(1));
    let blank = width.saturating_sub(text_width(&clipped));
    clipped + &" ".repeat(blank)
}

/// La largeur d'une colonne où tiennent ces textes, sans dépasser `most`.
fn column<'a>(texts: impl Iterator<Item = &'a str>, least: usize, most: usize) -> usize {
    let longest = texts.map(text_width).max().unwrap_or(0);
    longest.max(least).min(most) + 1
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    // Pas de guillemet ni de ponctuation seuls en bout de ligne.
    let text = text
        .replace("« ", "«\u{a0}")
        .replace(" »", "\u{a0}»")
        .replace(" :", "\u{a0}:")
        .replace(" ?", "\u{a0}?");
    let mut lines = vec![String::new()];
    for word in text.split([' ', '\n']) {
        // Un chemin peut être plus long qu'une ligne.
        let mut word = word;
        while text_width(word) > width.max(2) {
            let mut end = 0;
            for (at, letter) in word.char_indices() {
                let next = at + letter.len_utf8();
                if text_width(&word[..next]) > width.max(2) {
                    break;
                }
                end = next;
            }
            if lines.last().is_some_and(String::is_empty) {
                lines.pop();
            }
            lines.push(word[..end].to_owned());
            word = &word[end..];
        }
        let last = lines.last_mut().expect("there is always a last line");
        if last.is_empty() {
            last.push_str(word);
        } else if text_width(last) + 1 + text_width(word) <= width {
            last.push(' ');
            last.push_str(word);
        } else {
            lines.push(word.to_owned());
        }
    }
    lines
}

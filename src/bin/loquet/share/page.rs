//! Les pages écrites par Loquet : la liste d'un dossier et les erreurs. Sans script, et sans
//! rien demander ailleurs. Un nom de fichier n'y est jamais que du texte.

use std::fmt::Write as _;

use loquet::url;

use super::{files::List, text::Texts};

/// La taille d'une liste, à peu près. Chaque connexion peut en garder une en mémoire tant
/// qu'elle ne la lit pas, et il y en a une centaine.
const MAX_ROWS: usize = 1024 * 1024;

/// Rien d'autre que ce style ne peut s'appliquer.
pub const POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
                          form-action 'none'; frame-ancestors 'none'";

const STYLE: &str = "\
:root{color-scheme:light dark;--line:#8883;--soft:light-dark(#595959,#a6a6a6);--link:light-dark(#7a1fa2,#d9a6f2)}\
*{box-sizing:border-box}\
body{font:1rem/1.5 system-ui,sans-serif;max-width:46rem;margin:0 auto;padding:1.5rem 1rem;\
background:light-dark(#fff,#161616);color:light-dark(#1b1b1b,#eee)}\
h1{font-size:1.35rem;overflow-wrap:anywhere;margin:0 0 1rem}\
ul{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}\
li{border-bottom:1px solid var(--line)}\
a{color:var(--link)}\
li a,li p{display:flex;gap:1rem;justify-content:space-between;padding:.65rem .25rem;margin:0;text-decoration:none}\
li a:hover span,li a:focus span{text-decoration:underline}\
a:focus-visible{outline:2px solid var(--link);outline-offset:-2px}\
li span{overflow-wrap:anywhere;min-width:0}\
small,footer{color:var(--soft);font-size:.875rem}\
small{white-space:nowrap;font-variant-numeric:tabular-nums}\
footer{margin-top:1.5rem}";

/// `parts` : le chemin du dossier dans le partage.
pub fn listing(share: &str, parts: &[String], list: &List, texts: &Texts) -> String {
    let mut path = share.to_owned();
    for part in parts {
        path += " / ";
        path += part;
    }
    let mut rows = String::new();
    let mut shown = 0;
    for entry in &list.entries {
        let (slash, size) = match entry.is_folder {
            true => ("/", texts.folder.to_owned()),
            false => ("", size(entry.size, texts)),
        };
        // « ./ » : un nom comme « a:b » n'est pas le début d'une autre adresse.
        let row = format!(
            "<li><a href=\"./{}{slash}\"><span>{}{slash}</span><small>{size}</small></a>\n",
            url::encode(entry.name.as_bytes()),
            escape(&entry.name),
        );
        if rows.len() + row.len() > MAX_ROWS {
            break;
        }
        rows += &row;
        shown += 1;
    }
    let mut body = format!("<h1>{}</h1>\n", escape(&path));
    if shown < list.total {
        let more = texts.more.replacen("{}", &shown.to_string(), 1);
        let more = more.replacen("{}", &list.total.to_string(), 1);
        _ = writeln!(body, "<p>{more}</p>");
    }
    body += "<ul>\n";
    if !parts.is_empty() {
        _ = writeln!(
            body,
            "<li><a href=\"../\"><span>↑ {}</span></a>",
            texts.parent
        );
    }
    body += &rows;
    drop(rows);
    body += "</ul>\n";
    if list.total == 0 {
        _ = writeln!(body, "<p>{}</p>", texts.empty);
    }
    let mut page = document(&path, "", &body, texts.read_only, texts);
    page.shrink_to_fit();
    page
}

pub fn error((title, explanation): (&str, &str), texts: &Texts) -> String {
    let body = format!(
        "<h1>{}</h1>\n<p>{}</p>\n",
        escape(title),
        escape(explanation)
    );
    document(title, "", &body, texts.read_only, texts)
}

/// Chaque ligne : ce que c'est, l'adresse à ouvrir s'il y en a une, et le temps qui reste.
pub fn member(pc: &str, rows: &[(String, Option<String>, String)], texts: &Texts) -> String {
    let title = texts.open_to_you.replace("{}", pc);
    let mut body = format!("<h1>{}</h1>\n", escape(&title));
    if rows.is_empty() {
        _ = writeln!(body, "<p>{}</p>", texts.nothing_open);
    } else {
        body += "<ul>\n";
    }
    for (name, url, left) in rows {
        let content = format!(
            "<span>{}</span><small>{}</small>",
            escape(name),
            escape(left)
        );
        _ = match url {
            Some(url) => writeln!(body, "<li><a href=\"{}\">{content}</a>", escape(url)),
            None => writeln!(body, "<li><p>{content}</p>"),
        };
    }
    if !rows.is_empty() {
        body += "</ul>\n";
    }
    let refresh = "<meta http-equiv=\"refresh\" content=\"15\">\n";
    document(&title, refresh, &body, texts.by_loquet, texts)
}

fn document(title: &str, head: &str, body: &str, footer: &str, texts: &Texts) -> String {
    format!(
        "<!doctype html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         {head}<title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n{body}</main>\n\
         <footer>{}</footer>\n</body>\n</html>\n",
        texts.language,
        escape(title),
        footer
    )
}

/// `1,2 Mo`
fn size(bytes: u64, texts: &Texts) -> String {
    let mut unit = 0;
    let mut tenths = bytes.saturating_mul(10);
    while tenths >= 10_000 && unit + 1 < texts.units.len() {
        tenths = tenths.div_ceil(1000);
        unit += 1;
    }
    let (whole, tenth) = (tenths / 10, tenths % 10);
    if unit == 0 || whole >= 10 {
        format!("{whole}\u{a0}{}", texts.units[unit])
    } else {
        format!("{whole}{}{tenth}\u{a0}{}", texts.decimal, texts.units[unit])
    }
}

/// Du texte, dans une page ou dans un attribut. Ce qui change le sens de lecture se voit : un
/// nom ne doit pas pouvoir en imiter un autre.
fn escape(text: &str) -> String {
    let mut escaped = String::new();
    for c in text.chars() {
        match c {
            '&' => escaped += "&amp;",
            '<' => escaped += "&lt;",
            '>' => escaped += "&gt;",
            '"' => escaped += "&quot;",
            '\'' => escaped += "&#39;",
            c if c.is_control() => escaped.push('\u{fffd}'),
            '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => escaped.push('\u{fffd}'),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            files::Entry,
            text::{ENGLISH, FRENCH},
        },
        *,
    };

    #[test]
    fn a_name_is_only_text() {
        let entries = vec![Entry {
            name: "\"><script>alert('1')</script>.html".to_owned(),
            is_folder: false,
            size: 5,
        }];
        let list = List {
            total: entries.len(),
            entries,
        };
        let page = listing("<b>", &["a&b".to_owned()], &list, &FRENCH);
        assert!(!page.contains("<script") && !page.contains("<b>"));
        assert!(
            page.contains("href=\"./%22%3E%3Cscript%3Ealert%28%271%27%29%3C%2Fscript%3E.html\"")
        );
        assert!(page.contains("&lt;b&gt; / a&amp;b") && page.contains("href=\"../\""));
        assert!(page.contains("lang=\"fr\"") && page.contains("5\u{a0}o"));
    }

    #[test]
    fn a_page_stays_small_whatever_the_names() {
        let entries: Vec<Entry> = (0..10_000)
            .map(|number| Entry {
                name: format!("{number:05}{}", "\"".repeat(250)),
                is_folder: false,
                size: 1,
            })
            .collect();
        let list = List {
            entries,
            total: 12_000,
        };
        let page = listing("x", &[], &list, &FRENCH);
        assert!(page.len() < MAX_ROWS + 10_000, "{}", page.len());
        let shown = page.matches("<li>").count();
        assert!(shown > 100 && page.contains(&format!("{shown} premiers")));
        // Avant la liste : personne ne lit jusqu'en bas.
        assert!(page.find("premiers") < page.find("<ul>"));
        assert!(page.contains("12000"));
    }

    #[test]
    fn a_size_is_short() {
        let shown = |bytes| size(bytes, &FRENCH);
        assert_eq!(shown(999), "999\u{a0}o");
        assert_eq!(shown(1500), "1,5\u{a0}ko");
        assert_eq!(shown(25_000_000), "25\u{a0}Mo");
        assert_eq!(size(2_100_000_000, &ENGLISH), "2.1\u{a0}GB");
        assert!(shown(u64::MAX).ends_with("To"));
    }
}

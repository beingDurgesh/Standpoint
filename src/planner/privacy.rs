use super::{Json, unicode};

const UNPUBLISHED: &[&str] = &[
    "raw_ax",
    "html",
    "value",
    "url",
    "href",
    "backend_id",
    "backendDOMNodeId",
    "image_b64",
    "base64",
    "pixels",
    "rgb",
    "rgb24",
];

fn private_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let bare: String = lower
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | '.'))
        .collect();
    matches!(
        bare.as_str(),
        "secret"
            | "token"
            | "password"
            | "authorization"
            | "cookie"
            | "apikey"
            | "accesstoken"
            | "refreshtoken"
            | "authtoken"
            | "sessiontoken"
            | "credentials"
            | "privatekey"
    ) || (lower.starts_with("api") && lower.ends_with("key") && lower.chars().count() == 7)
}

pub(super) fn project(value: Json) -> Json {
    match value {
        Json::Object(fields) => {
            let typed = fields
                .iter()
                .any(|(k, v)| k == "kind" && v.text() == Some("type"));
            Json::Object(
                fields
                    .into_iter()
                    .filter(|(k, _)| {
                        !UNPUBLISHED.contains(&k.as_str())
                            && !private_key(k)
                            && !(typed && k == "text")
                    })
                    .map(|(key, value)| (key, project(value)))
                    .collect(),
            )
        }
        Json::Array(values) => Json::Array(values.into_iter().map(project).collect()),
        Json::String(text) => redact(&text.replace("\r\n", "\n").replace('\r', "\n"), false).into(),
        other => other,
    }
}

pub(super) fn clean(text: &str) -> String {
    let safe = redact(text, true);
    let normalized = unicode::nfc(&safe);
    normalized
        .split(unicode::space)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect()
}

fn strip_prefix<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    text.get(..word.len())
        .filter(|p| p.eq_ignore_ascii_case(word))
        .map(|_| &text[word.len()..])
}

fn skip_space(text: &str) -> usize {
    text.len() - text.trim_start_matches(unicode::space).len()
}

fn secret_start(text: &str) -> Option<(usize, bool)> {
    if let Some(tail) = strip_prefix(text, "bearer") {
        let space = skip_space(tail);
        if space > 0 {
            return Some((6 + space, false));
        }
    }
    for keyword in [
        "token",
        "secret",
        "password",
        "api_key",
        "api-key",
        "apikey",
        "authorization",
    ] {
        let Some(tail) = strip_prefix(text, keyword) else {
            continue;
        };
        let separator = keyword.len() + skip_space(tail);
        if text[separator..].starts_with(['=', ':']) {
            let tail = &text[separator + 1..];
            let authorization = keyword == "authorization";
            let space = if authorization {
                until(tail, |c| !matches!(c, ' ' | '\t'))
            } else {
                skip_space(tail)
            };
            return Some((separator + 1 + space, authorization));
        }
    }
    None
}

fn until(text: &str, delimiter: impl FnMut(char) -> bool) -> usize {
    text.find(delimiter).unwrap_or(text.len())
}

fn authorization_len(text: &str) -> usize {
    let mut end = until(text, |c| matches!(c, '\r' | '\n'));
    while let Some(tail) = text[end..]
        .strip_prefix("\r\n")
        .or_else(|| text[end..].strip_prefix(['\r', '\n']))
        .filter(|line| line.starts_with([' ', '\t']))
    {
        end = text.len() - tail.len() + until(tail, |c| matches!(c, '\r' | '\n'));
    }
    end
}

fn redact(text: &str, name: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut word_before = false;
    while i < text.len() {
        let rest = &text[i..];
        let url = strip_prefix(rest, "https://").or_else(|| strip_prefix(rest, "http://"));
        let image = strip_prefix(rest, "data:image/");
        let hidden = if let Some(tail) = url {
            let len = until(tail, unicode::space);
            let replacement = if name { "[REDACTED]" } else { "[REDACTED URL]" };
            (len > 0).then_some((rest.len() - tail.len() + len, replacement, 0))
        } else if let Some(tail) = image {
            let len = until(tail, |c| unicode::space(c) || c == '"');
            (len > 0).then_some((rest.len() - tail.len() + len, "[REDACTED IMAGE]", 0))
        } else if !word_before && rest.starts_with("sk-") {
            let len = until(&rest[3..], |c| {
                !(c == '-'
                    || c == '_'
                    || if name {
                        unicode::word(c)
                    } else {
                        c.is_ascii_alphanumeric()
                    })
            });
            (len > 0).then_some((3 + len, "[REDACTED]", 0))
        } else if !word_before && let Some((start, authorization)) = secret_start(rest) {
            let tail = &rest[start..];
            let len = if authorization {
                authorization_len(tail)
            } else {
                until(tail, |c| unicode::space(c) || matches!(c, ',' | ';'))
            };
            (len > 0).then_some((start + len, "[REDACTED]", if name { 0 } else { start }))
        } else {
            None
        };
        if let Some((len, replacement, keep)) = hidden {
            out.push_str(&rest[..keep]);
            out.push_str(replacement);
            word_before = rest[..len].chars().next_back().is_some_and(unicode::word);
            i += len;
        } else {
            let c = rest.chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
            word_before = unicode::word(c);
        }
    }
    out
}

use std::io::Read;
use std::sync::OnceLock;

// CPython 3.12 unicodedata (Unicode 15.0.0) as varint columns, raw deflate and base64:
// single-step canonical decompositions with a composition flag, case folds, combining
// classes, and isalnum/isdigit ranges. The lab generator uses its Unicode DB.
const DATA: &str = include_str!("unicode.b64");
static TABLES: OnceLock<Tables> = OnceLock::new();
const HANGUL: u32 = 0xac00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11a7;
const T_COUNT: u32 = 28;
const SYLLABLE_BLOCK: u32 = 21 * T_COUNT;

struct Tables {
    decompose: Vec<(u32, String)>,
    fold: Vec<(u32, String)>,
    combining: Vec<(u32, u32)>,
    compose: Vec<((u32, u32), u32)>,
    alnum: Vec<(u32, u32)>,
    digit: Vec<(u32, u32)>,
}

struct Reader(std::vec::IntoIter<u8>);

impl Reader {
    fn int(&mut self) -> u32 {
        let mut n = 0;
        for shift in (0..).step_by(7) {
            let b = self.0.next().unwrap();
            n |= u32::from(b & 0x7f) << shift;
            if b < 0x80 {
                break;
            }
        }
        n
    }

    fn ints(&mut self, n: usize) -> Vec<u32> {
        (0..n).map(|_| self.int()).collect()
    }

    fn signed(&mut self) -> i64 {
        let v = self.int();
        i64::from(v >> 1) ^ -i64::from(v & 1)
    }

    fn keys(&mut self) -> Vec<u32> {
        let mut key = u32::MAX;
        (0..self.int())
            .map(|_| {
                key = key.wrapping_add(self.int() + 1);
                key
            })
            .collect()
    }

    fn ranges(&mut self) -> Vec<(u32, u32)> {
        let starts = self.keys();
        starts.into_iter().map(|s| (s, s + self.int())).collect()
    }
}

fn expand(c: u32, single: &[(u32, Vec<u32>)], out: &mut String) {
    match single.binary_search_by_key(&c, |e| e.0) {
        Ok(i) => single[i].1.iter().for_each(|&x| expand(x, single, out)),
        Err(_) => out.push(char_from(c)),
    }
}

fn load() -> Tables {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut packed, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for v in DATA
        .bytes()
        .filter_map(|b| B64.iter().position(|&x| x == b))
    {
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            packed.push((acc >> bits) as u8);
        }
    }
    let mut data = Vec::new();
    flate2::read::DeflateDecoder::new(&packed[..])
        .read_to_end(&mut data)
        .unwrap();
    let r = &mut Reader(data.into_iter());

    let keys = r.keys();
    let tags = r.ints(keys.len());
    let mut first = 0;
    let firsts: Vec<i64> = keys
        .iter()
        .map(|_| {
            first += r.signed();
            first
        })
        .collect();
    let single: Vec<_> = keys
        .iter()
        .zip(&tags)
        .zip(firsts)
        .map(|((&c, &tag), first)| {
            let mut v = vec![first as u32];
            v.extend((tag > 0).then(|| r.int()));
            (c, v)
        })
        .collect();
    let decompose = keys
        .iter()
        .map(|&c| {
            let mut out = String::new();
            expand(c, &single, &mut out);
            (c, out)
        })
        .collect();
    let mut compose: Vec<_> = single
        .iter()
        .zip(&tags)
        .filter(|(_, tag)| **tag == 1)
        .map(|((c, v), _)| ((v[0], v[1]), *c))
        .collect();
    compose.sort_unstable();

    let keys = r.keys();
    let lens = r.ints(keys.len());
    let mut offset = 0;
    let firsts: Vec<i64> = keys
        .iter()
        .map(|&c| {
            offset += r.signed();
            i64::from(c) + offset
        })
        .collect();
    let fold = keys
        .into_iter()
        .zip(lens)
        .zip(firsts)
        .map(|((c, len), first)| {
            let rest = (1..len).map(|_| first + r.signed());
            (
                c,
                std::iter::once(first)
                    .chain(rest)
                    .map(|x| char_from(x as u32))
                    .collect(),
            )
        })
        .collect();

    let keys = r.keys();
    let classes = r.ints(keys.len());
    Tables {
        decompose,
        fold,
        combining: keys.into_iter().zip(classes).collect(),
        compose,
        alnum: r.ranges(),
        digit: r.ranges(),
    }
}

fn tables() -> &'static Tables {
    TABLES.get_or_init(load)
}

fn mapped(c: char, rows: &'static [(u32, String)]) -> Option<&'static str> {
    let i = rows.binary_search_by_key(&(c as u32), |r| r.0).ok()?;
    Some(&rows[i].1)
}

fn char_from(c: u32) -> char {
    char::from_u32(c).unwrap()
}

fn class(c: char) -> u32 {
    let rows = &tables().combining;
    rows.binary_search_by_key(&(c as u32), |r| r.0)
        .map_or(0, |i| rows[i].1)
}

fn compose(a: char, b: char) -> Option<char> {
    let (a, b) = (a as u32, b as u32);
    if (L_BASE..L_BASE + 19).contains(&a) && (V_BASE..V_BASE + 21).contains(&b) {
        return Some(char_from(
            HANGUL + (a - L_BASE) * SYLLABLE_BLOCK + (b - V_BASE) * T_COUNT,
        ));
    }
    if (HANGUL..=0xd7a3).contains(&a)
        && (a - HANGUL).is_multiple_of(T_COUNT)
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&b)
    {
        return Some(char_from(a + b - T_BASE));
    }
    let rows = &tables().compose;
    let index = rows.binary_search_by_key(&(a, b), |r| r.0).ok()?;
    Some(char_from(rows[index].1))
}

pub fn nfc(text: &str) -> String {
    if text.is_ascii() {
        return text.into();
    }
    let mut decomposed = Vec::new();
    for c in text.chars() {
        if (HANGUL..=0xd7a3).contains(&(c as u32)) {
            let syllable = c as u32 - HANGUL;
            for x in [
                L_BASE + syllable / SYLLABLE_BLOCK,
                V_BASE + (syllable % SYLLABLE_BLOCK) / T_COUNT,
            ] {
                decomposed.push((char_from(x), 0));
            }
            if !syllable.is_multiple_of(T_COUNT) {
                decomposed.push((char_from(T_BASE + syllable % T_COUNT), 0));
            }
        } else if let Some(decomposition) = mapped(c, &tables().decompose) {
            decomposed.extend(decomposition.chars().map(|x| (x, class(x))));
        } else {
            decomposed.push((c, class(c)));
        }
    }
    for run in decomposed.chunk_by_mut(|_, next| next.1 != 0) {
        run.sort_by_key(|(_, class)| *class);
    }
    let mut out = Vec::with_capacity(decomposed.len());
    let mut starter = None;
    let mut previous_class = 0;
    for (c, class) in decomposed {
        if (previous_class == 0 || previous_class < class)
            && let Some(i) = starter
            && let Some(composed) = compose(out[i], c)
        {
            out[i] = composed;
            continue;
        }
        if class == 0 {
            starter = Some(out.len());
        }
        out.push(c);
        previous_class = class;
    }
    out.into_iter().collect()
}

pub fn fold(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut out = String::new();
    for c in text.chars() {
        if let Some(expansion) = mapped(c, &tables().fold) {
            out.push_str(expansion);
        } else {
            out.push(c);
        }
    }
    out
}

fn in_ranges(c: char, rows: &[(u32, u32)]) -> bool {
    let c = c as u32;
    let index = rows.partition_point(|r| r.0 <= c);
    index > 0 && c <= rows[index - 1].1
}

pub fn word(c: char) -> bool {
    c == '_' || in_ranges(c, &tables().alnum)
}

pub fn digit(c: char) -> bool {
    in_ranges(c, &tables().digit)
}

pub fn space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

pub fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c| !word(c)).filter(|word| !word.is_empty())
}

pub fn whole_word(text: &str, phrase: &str) -> bool {
    !phrase.is_empty()
        && text.match_indices(phrase).any(|(i, part)| {
            !text[..i].chars().next_back().is_some_and(word)
                && !text[i + part.len()..].chars().next().is_some_and(word)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Lookups over every scalar value; the digest was taken from the retired unicode.bin tables.
    #[test]
    fn every_code_point_matches_the_retired_tables() {
        let mut h = Sha256::new();
        for c in (0..=0x10ffff).filter_map(char::from_u32) {
            let s = c.to_string();
            let d = mapped(c, &tables().decompose);
            let f = mapped(c, &tables().fold);
            let line = format!(
                "{:x}|{d:?}|{f:?}|{}|{}|{}|{}|{}|{}|{}\n",
                c as u32,
                class(c),
                word(c),
                digit(c),
                space(c),
                nfc(&s),
                fold(&s),
                nfc(d.unwrap_or(&s)),
            );
            h.update(line.as_bytes());
        }
        assert_eq!(
            hex(&h.finalize()),
            "cf6a95d1e11a4a865ab5ea0bd1add703787c34aa9d8ef19aa62f1a59c11c4478"
        );
    }

    // Re-serialises the tables in the retired unicode.bin layout and pins its SHA-256.
    #[test]
    fn tables_rebuild_the_retired_bytes() {
        let t = tables();
        let (mut out, mut strings) = (Vec::new(), Vec::new());
        let mut put = |words: &[u32]| words.iter().for_each(|w| out.extend(w.to_le_bytes()));
        for rows in [&t.decompose, &t.fold] {
            put(&[rows.len() as u32]);
            for (c, s) in rows {
                put(&[*c, strings.len() as u32, s.len() as u32]);
                strings.extend(s.bytes());
            }
        }
        put(&[t.combining.len() as u32]);
        t.combining.iter().for_each(|&(c, k)| put(&[c, k]));
        put(&[t.compose.len() as u32]);
        t.compose.iter().for_each(|&((a, b), c)| put(&[a, b, c]));
        for rows in [&t.alnum, &t.digit] {
            put(&[rows.len() as u32]);
            rows.iter().for_each(|&(a, b)| put(&[a, b]));
        }
        out.extend(strings);
        assert_eq!(out.len(), 80767);
        assert_eq!(
            hex(&Sha256::digest(&out)),
            "72e055a7050e11119b62068914d4efc9e5a6e3fc76bd082d5f9015e515087ad6"
        );
    }
}

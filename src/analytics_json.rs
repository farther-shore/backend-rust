//! Compact analytics JSON uses ECMAScript binary64 number rendering.
use serde::Serialize;
use std::io::{self, Write};

struct Formatter;

fn number(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let negative = value < 0.0;
    // serde_json's shortest formatter selects even final digits on ties,
    // matching ECMAScript; Rust Display selects the upper digit instead.
    let text = serde_json::to_string(&value.abs()).unwrap_or_default();
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let decimal = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let raw = mantissa.replace('.', "");
    let leading = raw.len() - raw.trim_start_matches('0').len();
    let digits = raw.trim_start_matches('0').trim_end_matches('0');
    let point = decimal + exponent - leading as i32;
    let sign = if negative { "-" } else { "" };
    if (-5..=21).contains(&point) {
        if point <= 0 {
            format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
        } else if point as usize >= digits.len() {
            format!(
                "{sign}{digits}{}",
                "0".repeat(point as usize - digits.len())
            )
        } else {
            let (left, right) = digits.split_at(point as usize);
            format!("{sign}{left}.{right}")
        }
    } else {
        let (first, rest) = digits.split_at(1);
        let fraction = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let exponent = point - 1;
        format!(
            "{sign}{first}{fraction}e{}{exponent}",
            if exponent >= 0 { "+" } else { "" }
        )
    }
}
impl serde_json::ser::Formatter for Formatter {
    fn write_f64<W: ?Sized + Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        writer.write_all(number(value).as_bytes())
    }
    fn write_i64<W: ?Sized + Write>(&mut self, writer: &mut W, value: i64) -> io::Result<()> {
        self.write_f64(writer, value as f64)
    }
    fn write_u64<W: ?Sized + Write>(&mut self, writer: &mut W, value: u64) -> io::Result<()> {
        self.write_f64(writer, value as f64)
    }
}
pub(crate) fn compact<T: ?Sized + Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut bytes = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes, Formatter,
    ))?;
    // A JSON serializer only writes valid UTF-8.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::number;
    #[test]
    fn shortest_roundtrip_ties_match_ecmascript() {
        assert_eq!(number(1e23), "1e+23");
        assert_eq!(number(1000000000000000100.0), "1000000000000000100");
        assert_eq!(number(2.9802322387695312e-8), "2.9802322387695312e-8");
    }
}

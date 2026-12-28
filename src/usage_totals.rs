//! Per-meter totals and the safe-integer bound every SDK enforces on them.

use std::collections::BTreeMap;

/// The largest integer every SDK and the platform carry exactly (2^53-1).
pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub(crate) fn totals<'a>(
    measurements: impl Iterator<Item = (&'a str, &'a BTreeMap<String, u64>)>,
) -> BTreeMap<String, u64> {
    let mut totals = BTreeMap::new();
    for (meter, values) in measurements {
        let total: &mut u64 = totals.entry(meter.to_owned()).or_default();
        for value in values.values() {
            *total = total.saturating_add(*value);
        }
    }
    totals
}

pub(crate) fn validate<'a>(
    measurements: impl Iterator<Item = (&'a str, &'a BTreeMap<String, u64>)>,
) -> Result<(), &'static str> {
    if totals(measurements)
        .values()
        .any(|total| *total > MAX_SAFE_INTEGER)
    {
        return Err("the combined meter total exceeds 2^53-1");
    }
    Ok(())
}

const UNITS_SCALE: usize = 9;

/// Parses a decimal with at most 9 whole and 9 fractional digits into
/// billionths.
pub(crate) fn parse_units(value: &str) -> Option<u128> {
    let (whole, fraction) = match value.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (value, None),
    };
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || whole.len() > 9 || (whole.len() > 1 && whole.starts_with('0')) {
        return None;
    }
    let fraction = match fraction {
        Some(fraction) if digits(fraction) && fraction.len() <= UNITS_SCALE => fraction,
        Some(_) => return None,
        None => "",
    };
    format!("{whole}{fraction:0<UNITS_SCALE$}").parse().ok()
}

pub(crate) fn format_units(total: u128) -> Option<String> {
    let scale = 10u128.pow(UNITS_SCALE as u32);
    let whole = total / scale;
    if whole >= scale {
        return None;
    }
    let fraction = format!("{:09}", total % scale);
    let fraction = fraction.trim_end_matches('0');
    Some(if fraction.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{fraction}")
    })
}

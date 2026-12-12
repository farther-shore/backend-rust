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

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Even 2^20 rows at the largest 64-bit amount add up to less than 2^84.
const TOTAL_LIMIT: u128 = 1 << 84;

#[derive(Debug, PartialEq)]
pub struct Report {
    pub population: usize,
    pub liabilities: u128,
    pub reserves: u128,
    pub missing: usize,
    pub unexpected: usize,
}

impl Report {
    pub fn to_json(&self) -> String {
        let (sign, diff) = if self.reserves >= self.liabilities {
            ("", self.reserves - self.liabilities)
        } else {
            ("-", self.liabilities - self.reserves)
        };
        let roster = if self.missing + self.unexpected == 0 { "complete" } else { "incomplete" };
        format!(
            "{{\n  \"population_count\": {},\n  \"liability_units\": \"{}\",\n  \"reserve_units\": \"{}\",\n  \"difference_units\": \"{sign}{diff}\",\n  \"roster_status\": \"{roster}\",\n  \"missing_from_population\": {},\n  \"not_on_roster\": {}\n}}",
            self.population, self.liabilities, self.reserves, self.missing, self.unexpected
        )
    }
}

pub fn check(private: &Path, roster: &Path, holdings: &Path) -> Result<Report, String> {
    let context = read(&private.join("context.json"))?;
    let snapshot = field(&context, "snapshot_id")?;
    let asset = field(&context, "asset")?;
    let block = field(&context, "block_hash")?;
    let network = field(&context, "network")?;
    if field(&context, "version")? != "1" {
        return Err("unknown schema version".into());
    }

    let rows = csv(&read(&private.join("rows.csv"))?, "customer_ref,snapshot_id,asset,amount_units,blinding")?;
    let (refs, liabilities) = tally(&rows, &snapshot, &asset)?;
    if field(&context, "population_count")? != refs.len().to_string() {
        return Err("population_count does not match the rows".into());
    }

    let mut approved = BTreeSet::new();
    for r in csv(&read(&holdings.join("approved.csv"))?, "address")? {
        if !approved.insert(r[0].to_ascii_lowercase()) {
            return Err("approved address repeated".into());
        }
    }
    let mut reserves = 0u128;
    for r in csv(&read(&holdings.join("balances.csv"))?, "network,address,block_hash,asset,units")? {
        if r[0] != network || r[2] != block || r[3] != asset {
            return Err("balance is for another network, block or asset".into());
        }
        if !approved.remove(&r[1].to_ascii_lowercase()) {
            return Err("balance address is not approved or is repeated".into());
        }
        reserves += units(&r[4], TOTAL_LIMIT)?;
    }
    if !approved.is_empty() {
        return Err("an approved address has no balance".into());
    }

    let mut listed = BTreeSet::new();
    for r in csv(&read(roster)?, "customer_ref")? {
        if !listed.insert(r[0].clone()) {
            return Err("roster reference repeated".into());
        }
    }
    Ok(Report {
        population: refs.len(),
        liabilities,
        reserves,
        missing: listed.difference(&refs).count(),
        unexpected: refs.difference(&listed).count(),
    })
}

fn tally(rows: &[Vec<String>], snapshot: &str, asset: &str) -> Result<(BTreeSet<String>, u128), String> {
    let mut refs = BTreeSet::new();
    let mut total = 0u128;
    for r in rows {
        if r[1] != snapshot || r[2] != asset {
            return Err("row belongs to another snapshot or asset".into());
        }
        total += units(&r[3], 1 << 64)?;
        if !refs.insert(r[0].clone()) {
            return Err(format!("duplicate customer_ref {}", r[0]));
        }
    }
    if refs.is_empty() || total >= TOTAL_LIMIT {
        return Err("empty population or total too large".into());
    }
    Ok((refs, total))
}

/// The count and total in the claim must match our own tally.
pub fn compare_claim(r: &Report, path: &Path) -> Result<(), String> {
    let claim = read(path)?;
    if field(&claim, "count")? != r.population.to_string() {
        return Err("claim count differs from the independent count".into());
    }
    if field(&claim, "liability_units")? != r.liabilities.to_string() {
        return Err("claim total differs from the independent total".into());
    }
    Ok(())
}

fn units(s: &str, limit: u128) -> Result<u128, String> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits || (s.len() > 1 && s.starts_with('0')) {
        return Err(format!("{s:?} is not a plain base-10 integer"));
    }
    match s.parse::<u128>() {
        Ok(v) if v < limit => Ok(v),
        _ => Err(format!("{s:?} is too large")),
    }
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// We can split on commas here because the format rules out commas and quotes in values.
fn csv(text: &str, header: &str) -> Result<Vec<Vec<String>>, String> {
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err(format!("header must be {header}"));
    }
    let width = header.split(',').count();
    lines
        .map(|l| {
            let r: Vec<String> = l.split(',').map(String::from).collect();
            if r.len() == width && !l.contains('"') { Ok(r) } else { Err(format!("malformed line {l:?}")) }
        })
        .collect()
}

/// Reads one value from a flat JSON object. The rules for context.json and
/// claim.json allow neither nested objects nor escape sequences.
fn field(json: &str, key: &str) -> Result<String, String> {
    if json.contains('\\') {
        return Err("escapes are not allowed".into());
    }
    let quoted = format!("\"{key}\"");
    let mut parts = json.split(&quoted);
    let (_, rest, extra) = (parts.next(), parts.next(), parts.next());
    let rest = rest.ok_or(format!("{key} is missing"))?;
    if extra.is_some() {
        return Err(format!("{key} appears twice"));
    }
    let v = rest.trim_start().strip_prefix(':').ok_or(format!("{key} has no value"))?.trim_start();
    let end = |s: &str, stop: &[char]| s.find(stop).map(|i| s[..i].to_string()).ok_or(format!("{key} is cut short"));
    match v.strip_prefix('"') {
        Some(s) => end(s, &['"']),
        None => end(v, &[',', '}', '\n', ' ']),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, amount: &str) -> Vec<String> {
        [name, "s", "a", amount, "b"].map(String::from).to_vec()
    }

    #[test]
    fn p5_01_three_amounts_total_1000() {
        let (refs, total) = tally(&[row("x", "125"), row("y", "375"), row("z", "500")], "s", "a").unwrap();
        assert_eq!((refs.len(), total), (3, 1000));
    }

    #[test]
    fn p5_01_bad_rows_fail() {
        for bad in ["-1", "+1", "1.5", "01", "", " 1", "1e3", "18446744073709551616"] {
            assert!(tally(&[row("x", bad)], "s", "a").is_err(), "accepted {bad:?}");
        }
        assert!(tally(&[row("x", "18446744073709551615")], "s", "a").is_ok());
        assert!(tally(&[row("x", "1"), row("x", "2")], "s", "a").is_err());
        assert!(tally(&[row("x", "1")], "other", "a").is_err());
        assert!(tally(&[row("x", "1")], "s", "other").is_err());
        assert!(tally(&[], "s", "a").is_err());
    }

    #[test]
    fn p5_01_field_reader_is_strict() {
        assert_eq!(field("{\"a\": 3,\"b\":\"x\"}", "a").unwrap(), "3");
        assert_eq!(field("{\"a\": 3,\"b\":\"x\"}", "b").unwrap(), "x");
        assert!(field("{\"a\":1,\"a\":2}", "a").is_err());
        assert!(field("{}", "a").is_err());
    }
}

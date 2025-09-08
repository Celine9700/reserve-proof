use std::fs;
use std::path::Path;

const SNAPSHOT: &str = "snap-2026-01-31";
const ASSET: &str = "test-usd";
const NETWORK: &str = "local-test-1";
const BLOCK: &str = "0x5f1c0e7a9b3d42688e1f7c5a0b9d3e2f4a6c8b0d1e3f5a7b9c0d2e4f6a8b1c3d";

/// Addresses of the disposable wallets in cmd/testwallet. Their keys are public.
const WALLETS: [&str; 2] = ["0xbc20c676d8098f21360ade9e44df8290c516adbc", "0x624104552a3157d46c44dbd9a18bd0f9f4763a6c"];

struct Row {
    customer: String,
    amount: u64,
}

/// Holdings label and the units in each test wallet.
type Holdings = Vec<(&'static str, [u128; 2])>;

pub fn write(name: &str, accounts: usize, out: &Path) -> Result<String, String> {
    let three = || {
        // Start with C, A, B. No free pass for a missing sort.
        [("cust-c7", 500), ("cust-a2", 125), ("cust-b5", 375)]
            .map(|(c, amount)| Row { customer: c.into(), amount })
            .into_iter()
            .collect::<Vec<_>>()
    };
    let (rows, dropped, holdings): (Vec<Row>, Option<&str>, Holdings) = match name {
        "three" => (three(), None, vec![("exact", [600, 400]), ("deficit", [600, 399])]),
        "dropped" => (three(), Some("cust-b5"), vec![("exact", [600, 400])]),
        "synth" => {
            if accounts == 0 || accounts > 1_000_000 {
                return Err("--accounts must be between 1 and 1000000".into());
            }
            let mut rng = Rng(2026);
            let rows: Vec<Row> = (0..accounts)
                .map(|i| Row { customer: format!("synth-{i:07}"), amount: rng.next() % 1_000_000_000_000 })
                .collect();
            let total: u128 = rows.iter().map(|r| r.amount as u128).sum();
            (rows, None, vec![("exact", [total / 2, total - total / 2])])
        }
        _ => return Err(format!("unknown fixture {name}")),
    };

    // Save the whole roster first. Otherwise the missing customer would vanish from both lists.
    let roster: String = rows.iter().map(|r| format!("{}\n", r.customer)).collect();
    save(&out.join("roster.csv"), &format!("customer_ref\n{roster}"))?;

    let mut blinding = Rng(0x5eed);
    let mut csv = String::from("customer_ref,snapshot_id,asset,amount_units,blinding\n");
    let mut count = 0;
    for r in &rows {
        let b = blinding.hex62();
        if Some(r.customer.as_str()) == dropped {
            continue;
        }
        count += 1;
        csv += &format!("{},{SNAPSHOT},{ASSET},{},{b}\n", r.customer, r.amount);
    }
    save(&out.join("private/rows.csv"), &csv)?;
    save(
        &out.join("private/context.json"),
        &format!(
            "{{\n  \"version\": 1,\n  \"network\": \"{NETWORK}\",\n  \"block_hash\": \"{BLOCK}\",\n  \"cutoff\": \"2026-01-31T00:00:00Z\",\n  \"asset\": \"{ASSET}\",\n  \"decimals\": 2,\n  \"units\": \"cent\",\n  \"snapshot_id\": \"{SNAPSHOT}\",\n  \"population_count\": {count}\n}}\n"
        ),
    )?;

    for (label, units) in &holdings {
        let dir = out.join("holdings").join(label);
        save(&dir.join("approved.csv"), &format!("address\n{}\n{}\n", WALLETS[0], WALLETS[1]))?;
        let mut b = String::from("network,address,block_hash,asset,units\n");
        for (w, u) in WALLETS.iter().zip(units) {
            b += &format!("{NETWORK},{w},{BLOCK},{ASSET},{u}\n");
        }
        save(&dir.join("balances.csv"), &b)?;
        let report = crate::check::check(&out.join("private"), &out.join("roster.csv"), &dir)?;
        save(&out.join(format!("expected-{label}.json")), &(report.to_json() + "\n"))?;
    }
    Ok(format!("wrote {name} fixture with {count} rows to {}", out.display()))
}

fn save(path: &Path, text: &str) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent directory")?;
    fs::create_dir_all(dir).and_then(|_| fs::write(path, text)).map_err(|e| format!("{}: {e}", path.display()))
}

/// SplitMix64 gives us the same test data on every run. Anyone can predict it.
/// Real balances need blinding values from a cryptographically secure generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn hex62(&mut self) -> String {
        let s: String = (0..4).map(|_| format!("{:016x}", self.next())).collect();
        s[..62].to_string()
    }
}

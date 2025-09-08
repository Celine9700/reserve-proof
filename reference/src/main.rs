//! An independent ledger for tests. It creates fake accounts and checks
//! the customer count, amount owed and coverage using whole numbers.
//! It shares only the file format (schema/README.md) with the Go code.
//! It skips hashes, signatures and proofs.

mod check;
mod fixture;

use std::collections::HashMap;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ledger: {e}");
            ExitCode::FAILURE
        }
    }
}

const USAGE: &str = "usage: ledger --fixture three|dropped|synth [--accounts N] --out DIR\n       ledger --check DIR --roster FILE --holdings DIR [--claim FILE]";

fn run(args: &[String]) -> Result<String, String> {
    let mut opts: HashMap<&str, &str> = HashMap::new();
    for pair in args.chunks(2) {
        match pair {
            [k, v] if k.starts_with("--") => {
                if opts.insert(&k[2..], v).is_some() {
                    return Err(format!("{k} given twice"));
                }
            }
            _ => return Err(USAGE.into()),
        }
    }
    let need = |k: &str| opts.get(k).copied().ok_or_else(|| format!("--{k} is required\n{USAGE}"));
    if let Some(name) = opts.get("fixture") {
        let accounts = match opts.get("accounts") {
            Some(n) => n.parse().map_err(|_| "--accounts must be a number".to_string())?,
            None => 1000,
        };
        return fixture::write(name, accounts, need("out")?.as_ref());
    }
    let report = check::check(need("check")?.as_ref(), need("roster")?.as_ref(), need("holdings")?.as_ref())?;
    if let Some(claim) = opts.get("claim") {
        check::compare_claim(&report, claim.as_ref())?;
    }
    Ok(report.to_json())
}

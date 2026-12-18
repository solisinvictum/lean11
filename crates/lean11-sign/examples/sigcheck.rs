//! Developer tool: `sigcheck cat <file.cat> [files...]` or `sigcheck pe <file>`.

use lean11_sign::{TrustStore, authenticode, unix_now, verify_package};
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let store = TrustStore::microsoft();
    match args.first().map(String::as_str) {
        Some("cat") if args.len() == 2 => {
            // catalog signature only, no member files
            let b = std::fs::read(&args[1]).expect("read");
            let v = match lean11_sign::catalog::verify_catalog(&b, &store, unix_now(), lean11_sign::DRIVER_PURPOSES) {
                Ok((cat, sig)) => {
                    let status = match sig.trust() {
                        lean11_sign::Trust::Microsoft => "signed-microsoft",
                        lean11_sign::Trust::ThirdParty => "signed-third-party",
                    };
                    let reason = if status == "signed-third-party" { sig.chain.notes.first().cloned() } else { None };
                    let os: std::collections::BTreeSet<String> = cat.members.iter().filter_map(|m| m.os.clone()).collect();
                    serde_json::json!({"status": status, "reason": reason, "attributes": cat.attributes, "member_os": os, "signature": sig})
                }
                Err(e) => serde_json::json!({"status": "invalid", "reason": format!("catalog: {e}")}),
            };
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        }
        Some("cat") if args.len() > 2 => {
            let files: Vec<(String, &Path)> = args[2..].iter().map(|f| (f.clone(), Path::new(f.as_str()))).collect();
            let rep = verify_package(Some(Path::new(&args[1])), &files, &store, unix_now());
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
        }
        Some("pe") if args.len() == 2 => {
            let b = std::fs::read(&args[1]).expect("read");
            match authenticode::verify_pe(&b, &store, unix_now(), &[lean11_sign::x509::EKU_CODE_SIGNING]) {
                Ok(v) if v.is_empty() => println!("unsigned"),
                Ok(v) => {
                    for s in v {
                        match s {
                            Ok(s) => println!("{}", serde_json::to_string_pretty(&s).unwrap()),
                            Err(e) => println!("invalid: {e}"),
                        }
                    }
                }
                Err(e) => println!("error: {e}"),
            }
        }
        _ => eprintln!("usage: sigcheck cat <file.cat> [files...] | sigcheck pe <file>"),
    }
}

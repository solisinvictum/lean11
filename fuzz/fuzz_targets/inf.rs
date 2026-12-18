//! INF parser, string substitution and the section walk of the importer.
#![no_main]
use lean11_core::inf::{self, Inf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let i = Inf::from_bytes(data);
    let strings = i.strings();
    for name in i.section_names().into_iter().take(16) {
        if let Some(lines) = i.section(&name) {
            for l in lines.iter().take(16) {
                let _ = inf::subst(&format!("{l:?}"), &strings);
            }
        }
        let _ = inf::needed_sections("fuzz.inf", &i, &name, &|n: &str| if n.eq_ignore_ascii_case("fuzz.inf") { Some(i.clone()) } else { None });
    }
    let _ = i.version_value("Class");
    let _ = i.directive_values("Version", "CatalogFile");
});

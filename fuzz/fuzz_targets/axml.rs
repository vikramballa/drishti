#![no_main]
// Android binary manifest + DEX method table: must never panic or hang on
// hostile input (app vetting reads untrusted APKs).
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = drishti_bundle::axml::parse(data);
    let _ = drishti_loader::dex::method_refs(data, &mut |_, _| true);
});

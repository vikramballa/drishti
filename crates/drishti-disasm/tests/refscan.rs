//! "Who uses this?" on real ARM64 code (fixtures/explain-arm64.c).
use drishti_disasm::refscan::{self, RefKind};
use std::collections::HashSet;

#[test]
fn finds_the_call_to_time_and_its_function() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/explain-arm64.dylib"
    );
    let blob = drishti_loader::open(std::path::Path::new(p)).expect("fixture");
    let img = drishti_loader::load_image(blob, None).expect("image");
    let entry = img
        .symbols
        .iter()
        .find(|s| s.name == "_on_event")
        .expect("symbol")
        .addr
        .0;
    let stub = *img
        .stubs
        .iter()
        .find(|(_, i)| {
            img.imports
                .get(**i as usize)
                .is_some_and(|s| s.name == "_time")
        })
        .expect("time stub")
        .0;
    let targets: HashSet<u64> = [stub].into_iter().collect();
    let (sites, counts) = refscan::scan(&img, &targets, 10);
    assert_eq!(counts.get(&stub), Some(&1));
    let (site, kind) = sites[&stub][0];
    assert_eq!(kind, RefKind::Call);
    assert!(site > entry);
    // Placed in on_event with and without the function table.
    assert_eq!(refscan::function_start(&img, site, &[]), Some(entry));
    let mut bare = drishti_loader::load_image(
        drishti_loader::open(std::path::Path::new(p)).expect("fixture"),
        None,
    )
    .expect("image");
    bare.function_ranges.clear();
    assert_eq!(refscan::function_start(&bare, site, &[]), Some(entry));
}

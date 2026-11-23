//! "What does this function calculate?" on real ARM64 code
//! (fixtures/explain-arm64.c, built with clang -O1).
use drishti_disasm::explain::{self, Hints};

#[test]
fn idle_timer_is_explained() {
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
    let names = drishti_loader::objc::Names::new(&img);
    let e = explain::explain(&img, &names, &Hints::default(), entry, None).expect("explain");
    assert_eq!(e.name.as_deref(), Some("on_event"));
    for t in ["time", "duration", "threshold", "counter"] {
        assert!(e.tags.contains(&t), "{t} missing: {:?}", e.steps);
    }
    assert!(e.numbers.iter().any(|n| n == "30"), "{:?}", e.numbers);
    assert!(e.writes.iter().any(|w| w == "arg0.field_0x0"));
    assert!(e.writes.iter().any(|w| w == "arg0.field_0x8"));
    assert!(e.steps.iter().any(|s| s.kind == "compare"
        && s.code.contains("time(0) - arg0.field_0x0")
        && s.code.contains("30")));
    assert!(e.summary.iter().any(|s| s.contains("time limit of 30")));
    // The counter only moves on the idle path, and says so.
    let w = e
        .steps
        .iter()
        .find(|s| s.kind == "write" && s.code.starts_with("arg0.field_0x8"))
        .expect("counter write");
    assert_eq!(
        w.when.as_deref(),
        Some("If `now - arg0.field_0x0` is more than 30")
    );
    let clock = e.steps.iter().find(|s| s.kind == "call").expect("call");
    assert_eq!(clock.when, None);
    assert!(
        e.summary
            .iter()
            .any(|s| s == "If `now - arg0.field_0x0` is more than 30: adds 1 to the counter `arg0.field_0x8`."),
        "{:?}",
        e.summary
    );
}

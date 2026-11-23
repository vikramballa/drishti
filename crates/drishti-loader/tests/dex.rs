//! DEX reader on a real `d8`-built file (source in fixtures/attention-src).

#[test]
fn reads_classes_methods_fields_and_string_uses() {
    let b = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/attention.dex"
    ))
    .expect("fixture");
    let s = drishti_loader::dex::scan(&b, &mut |_| true);
    assert_eq!(s.skipped_methods, 0);
    let c = s
        .classes
        .iter()
        .find(|c| c.name == "com.example.feed.ReelsViewer")
        .expect("class");
    for m in [
        "onItemVisible",
        "onItemHidden",
        "shouldAutoplayNext",
        "prefetchNextVideo",
    ] {
        assert!(c.methods.iter().any(|x| x == m), "{m}: {:?}", c.methods);
    }
    for f in ["mStartMs", "mWatchTimeMs", "mLoopCount", "mAutoplayEnabled"] {
        assert!(c.fields.iter().any(|x| x == f), "{f}: {:?}", c.fields);
    }
    let u = s
        .string_uses
        .iter()
        .find(|u| u.string == "reels_watch_time")
        .expect("const-string use");
    assert_eq!(u.class, "com.example.feed.ReelsViewer");
    assert_eq!(u.method, "onItemHidden");
}

#[test]
fn finds_who_reads_writes_and_calls() {
    let b = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/attention.dex"
    ))
    .expect("fixture");
    let cls = "com.example.feed.ReelsViewer";
    let r = drishti_loader::dex::refs_to(&b, cls, "mStartMs", 50);
    let has = |m: &str, a: &str| r.iter().any(|x| x.method == m && x.access == a);
    assert!(has("onItemVisible", "write"), "{r:?}");
    assert!(has("onItemHidden", "read"), "{r:?}");
    assert!(!has("onItemHidden", "write"), "{r:?}");
    let loops = drishti_loader::dex::refs_to(&b, cls, "mLoopCount", 50);
    assert!(
        loops
            .iter()
            .any(|x| x.method == "shouldAutoplayNext" && x.access == "read")
    );
    let calls = drishti_loader::dex::refs_to(
        &b,
        "com.example.feed.ReelsViewer$EventLogger",
        "logEvent",
        50,
    );
    let mut callers: Vec<&str> = calls.iter().map(|x| x.method.as_str()).collect();
    callers.sort();
    assert_eq!(callers, ["onItemHidden", "prefetchNextVideo"]);

    // Use counts in the scan line up with the members.
    let s = drishti_loader::dex::scan(&b, &mut |_| false);
    let c = s.classes.iter().find(|c| c.name == cls).expect("class");
    let uses = |f: &str| {
        let i = c.fields.iter().position(|x| x == f).expect("field");
        c.field_uses[i]
    };
    assert_eq!(uses("mStartMs"), 2);
    assert!(uses("mLoopCount") >= 2);
    let l = s
        .classes
        .iter()
        .find(|c| c.name.ends_with("$EventLogger"))
        .expect("logger");
    let i = l.methods.iter().position(|m| m == "logEvent").expect("m");
    assert_eq!(l.method_uses[i], 2);
}

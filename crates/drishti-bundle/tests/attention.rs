//! Attention map over a real DEX (fixture shared with drishti-loader).
use drishti_bundle::attention::{Collector, Evidence, FileRef, Kind};

#[test]
fn finds_watch_time_autoplay_and_prefetch_in_dex() {
    let b = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../drishti-loader/tests/fixtures/attention.dex"
    ))
    .expect("fixture");
    let mut c = Collector::new();
    let f = c.file(FileRef {
        path: "classes.dex".into(),
        kind: "dex".into(),
        size: b.len() as u64,
        note: None,
    });
    let s = drishti_loader::dex::scan(&b, &mut |_| true);
    for cl in &s.classes {
        for m in &cl.methods {
            c.add(Evidence::new(Kind::JavaMethod, m.clone(), f).owner(cl.name.clone()));
        }
        for fl in &cl.fields {
            c.add(Evidence::new(Kind::JavaField, fl.clone(), f).owner(cl.name.clone()));
        }
    }
    for u in s.string_uses {
        c.add(
            Evidence::new(Kind::JavaString, u.string, f)
                .owner(u.class)
                .method(u.method),
        );
    }
    let r = c.finish();
    let ids: Vec<&str> = r
        .groups
        .iter()
        .flat_map(|g| g.mechanics.iter().map(|m| m.mechanic.id))
        .collect();
    for want in ["watch_time", "autoplay", "prefetch"] {
        assert!(ids.contains(&want), "{want} missing from {ids:?}");
    }
    let wt = r
        .groups
        .iter()
        .flat_map(|g| &g.mechanics)
        .find(|m| m.mechanic.id == "watch_time")
        .expect("watch_time");
    assert!(
        wt.evidence
            .iter()
            .any(|e| e.kind == Kind::JavaString && e.method.as_deref() == Some("onItemHidden"))
    );
}

#[test]
fn members_of_a_matching_class_count_and_used_code_ranks_first() {
    let mut c = Collector::new();
    let f = c.file(FileRef {
        path: "App".into(),
        kind: "macho".into(),
        size: 1,
        note: None,
    });
    // The class name says "time spent"; its members' names do not.
    let cm = c.class_mechanics(Kind::Class, "XYTimeSpentMonitor", f);
    assert!(!cm.is_empty());
    let mut quiet = Evidence::new(Kind::Method, "applicationDidSendEvent", f)
        .owner("XYTimeSpentMonitor")
        .addr(0x1000);
    quiet.uses = Some(0);
    c.add_member(quiet, &cm);
    let mut busy = Evidence::new(Kind::Field, "_lastActivityTime", f).owner("XYTimeSpentMonitor");
    busy.uses = Some(12);
    c.add_member(busy, &cm);
    // An unrelated class's member with no matching name is not evidence.
    let chat = c.class_mechanics(Kind::Class, "XYChatList", f);
    assert!(chat.is_empty());
    c.add_member(
        Evidence::new(Kind::Method, "applicationDidSendEvent", f).owner("XYChatList"),
        &chat,
    );
    let r = c.finish();
    let ts = r
        .groups
        .iter()
        .flat_map(|g| &g.mechanics)
        .find(|m| m.mechanic.id == "time_spent")
        .expect("time_spent");
    let names: Vec<&str> = ts.evidence.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["_lastActivityTime", "applicationDidSendEvent"]);
    assert!(ts.evidence.iter().all(|e| e.strong));
    assert!(
        ts.evidence
            .iter()
            .all(|e| e.owner.as_deref() == Some("XYTimeSpentMonitor"))
    );
}

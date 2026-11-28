//! MCP stdio round trip: spawn `drishti mcp`, speak JSON-RPC 2.0 over
//! stdin/stdout, and check initialise, tool listing, tool calls, renames
//! persisted to the data directory, and error handling.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Mcp {
    fn start(data: &std::path::Path) -> Mcp {
        let mut child = Command::new(env!("CARGO_BIN_EXE_drishti"))
            .arg("mcp")
            .arg("--data")
            .arg(data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn drishti mcp");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Mcp {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, line: &str) {
        let w = self.stdin.as_mut().expect("stdin open");
        writeln!(w, "{line}").expect("write");
        w.flush().expect("flush");
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read");
        assert!(!line.is_empty(), "server closed stdout");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad JSON {line:?}: {e}"))
    }

    fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send_raw(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
        let r = self.recv();
        assert_eq!(r["jsonrpc"], "2.0");
        assert_eq!(r["id"], id, "reply id mismatch: {r}");
        r
    }

    fn tool(&mut self, id: u64, name: &str, args: Value) -> (bool, String) {
        let r = self.call(id, "tools/call", json!({"name": name, "arguments": args}));
        let res = &r["result"];
        let text = res["content"][0]["text"].as_str().unwrap_or("").to_string();
        (res["isError"].as_bool().unwrap_or(true), text)
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("drishti-mcp-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// A native binary to inspect: a corpus program when clang exists,
/// otherwise the `drishti` executable itself.
fn sample(dir: &std::path::Path) -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/src/netclient.c");
    let out = dir.join("netclient");
    let ok = Command::new("clang")
        .arg("-O1")
        .arg("-o")
        .arg(&out)
        .arg(&src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        out
    } else {
        PathBuf::from(env!("CARGO_BIN_EXE_drishti"))
    }
}

#[test]
fn mcp_stdio_round_trip() {
    let dir = tmpdir("rt");
    let data = dir.join("data");
    let bin = sample(&dir);
    let path = bin.to_string_lossy().to_string();
    let mut m = Mcp::start(&data);

    // Handshake.
    let r = m.call(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}),
    );
    assert_eq!(r["result"]["serverInfo"]["name"], "drishti");
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    // Notifications get no reply: the next reply must belong to id 2.
    m.send_raw(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    let r = m.call(2, "ping", json!({}));
    assert!(r["result"].is_object());

    // Tool listing: every tool has a schema.
    let r = m.call(3, "tools/list", json!({}));
    let tools = r["result"]["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for want in [
        "open_binary",
        "list_functions",
        "function",
        "decompile",
        "emulate",
        "file_info",
        "xrefs_from",
        "compare_engines",
        "verify_claim",
        "ai_task",
        "disassemble",
        "xrefs_to",
        "strings",
        "imports",
        "search_bytes",
        "rename",
        "comment",
        "data_inventory",
        "rules_table",
        "taint_flows",
        "ssa_form",
    ] {
        assert!(names.contains(&want), "missing tool {want}: {names:?}");
    }
    assert!(tools.iter().all(|t| t["inputSchema"]["type"] == "object"));

    // open_binary returns JSON facts.
    let (err, text) = m.tool(4, "open_binary", json!({"path": path}));
    assert!(!err, "{text}");
    let facts: Value = serde_json::from_str(&text).expect("open_binary JSON");
    assert!(facts["functions"].as_u64().unwrap_or(0) > 0);
    assert_eq!(facts["sha256"].as_str().map(str::len), Some(64));
    assert!(facts["summary"].as_str().is_some_and(|s| !s.is_empty()));

    // list_functions → pick a real (non-thunk) function.
    let (err, text) = m.tool(
        5,
        "list_functions",
        json!({"path": path, "sort": "size", "limit": 5}),
    );
    assert!(!err, "{text}");
    let addr = text
        .lines()
        .skip(2)
        .find(|l| !l.contains("[import thunk]"))
        .and_then(|l| l.split_whitespace().next())
        .expect("a function line")
        .to_string();
    assert!(addr.starts_with("0x"), "{text}");

    // function / disassemble / xrefs work on that address.
    let (err, text) = m.tool(6, "function", json!({"path": path, "addr": addr}));
    assert!(!err && !text.is_empty(), "{text}");
    let (err, text) = m.tool(
        7,
        "disassemble",
        json!({"path": path, "addr": addr, "count": 4}),
    );
    assert!(!err && text.lines().count() >= 4, "{text}");
    let (err, _) = m.tool(8, "xrefs_to", json!({"path": path, "addr": addr}));
    assert!(!err);

    // decompile: Drishti's own decompiler, by address and by name.
    let (err, text) = m.tool(9, "decompile", json!({"path": path, "addr": addr}));
    assert!(!err, "{text}");
    assert!(
        text.contains("Drishti core decompiler") && text.contains('{') && text.contains("gotos"),
        "{text}"
    );
    let (err, text) = m.tool(10, "decompile", json!({"path": path, "name": "main"}));
    assert!(!err, "{text}");
    assert!(text.contains("main("), "{text}");
    let (err, _) = m.tool(11, "decompile", json!({"path": path, "name": "no_such_fn"}));
    assert!(err, "an unknown name is an error");

    // emulate: the corpus `parse_port` returns its argument's value (P7.1).
    if bin.ends_with("netclient") {
        let (err, text) = m.tool(
            12,
            "emulate",
            json!({"path": path, "name": "parse_port", "args": ["\"8080\""]}),
        );
        assert!(!err, "{text}");
        let v: Value = serde_json::from_str(&text).expect("json outcome");
        assert_eq!(v["status"]["kind"], "returned", "{v}");
        assert_eq!(v["ret"], 8080, "{v}");
    }

    // file_info / xrefs_from / verify_claim (P7.6).
    let (err, text) = m.tool(13, "file_info", json!({"path": path}));
    assert!(!err, "{text}");
    let fi: Value = serde_json::from_str(&text).expect("file_info json");
    assert!(fi["functions"].as_u64().unwrap_or(0) > 0, "{fi}");
    let (err, text) = m.tool(14, "xrefs_from", json!({"path": path, "addr": addr}));
    assert!(!err && text.contains("reference(s) from"), "{text}");
    if bin.ends_with("netclient") {
        let (err, text) = m.tool(
            15,
            "verify_claim",
            json!({"path": path, "claims": [
                {"type": "calls_function", "function": "usage", "target": "fatal"},
                {"type": "calls_import", "function": "usage", "import": "socket"},
                {"type": "returns_constant", "function": "parse_port", "value": 443}
            ]}),
        );
        assert!(!err, "{text}");
        let v: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(v[0]["status"], "verified", "{v}");
        assert_eq!(v[1]["status"], "refuted", "{v}");
        assert_eq!(v[2]["status"], "refuted", "{v}");
        // compare_engines: Drishti's own decompiler always answers.
        let (err, text) = m.tool(
            16,
            "compare_engines",
            json!({"path": path, "addr": addr, "wait_s": 1}),
        );
        assert!(!err, "{text}");
        let v: Value = serde_json::from_str(&text).expect("json");
        assert_eq!(v["engines"]["core"]["status"], "done", "{v}");
    }

    // The data-collection inventory runs and reports in plain words.
    // Both read apps and Mach-O; the Linux sample is an ELF, which they
    // must decline in words rather than fail.
    let macho = cfg!(target_os = "macos");
    let (err, text) = m.tool(20, "data_inventory", json!({"path": path}));
    if macho {
        assert!(!err, "{text}");
        assert!(text.contains("source(s) reachable in code"), "{text}");
        assert!(text.contains("Evidence is by name"), "{text}");
    } else {
        assert!(err && text.contains("reads apps and native code"), "{text}");
    }

    // The rules walker runs and reports in plain words (0 rules is fine on
    // non-ARM64 hosts; it must not error).
    let (err, text) = m.tool(21, "rules_table", json!({"path": path}));
    if macho {
        assert!(!err, "{text}");
        assert!(text.contains("rule(s) in"), "{text}");
    } else {
        assert!(!err || !text.is_empty(), "{text}");
    }

    // Value-flow taint runs and reports in plain words (0 flows is fine).
    let (err, text) = m.tool(22, "taint_flows", json!({"path": path}));
    assert!(!err, "{text}");
    assert!(text.contains("proven flow(s) in"), "{text}");
    let (err, text) = m.tool(
        23,
        "ssa_form",
        json!({"path": path, "only": "main", "limit": 20}),
    );
    assert!(!err, "ssa_form: {text}");
    assert!(
        text.contains("verifier problem(s)"),
        "ssa_form text: {text}"
    );

    // Rename is persisted and visible in later listings.
    let (err, text) = m.tool(
        9,
        "rename",
        json!({"path": path, "addr": addr, "name": "renamed_by_test"}),
    );
    assert!(!err && text.contains("saved"), "{text}");
    let (err, text) = m.tool(
        10,
        "list_functions",
        json!({"path": path, "filter": "renamed_by_test"}),
    );
    assert!(
        !err && text.contains(&addr) && text.starts_with("1 functions"),
        "{text}"
    );
    assert!(data.join("drishti.db").is_file());

    // Errors are reported in-band, and the session survives them.
    let (err, text) = m.tool(
        11,
        "rename",
        json!({"path": path, "addr": "0x1", "name": "x"}),
    );
    assert!(err, "{text}");
    let (err, _) = m.tool(12, "function", json!({}));
    assert!(err);
    let (err, _) = m.tool(13, "open_binary", json!({"path": "/nonexistent/file"}));
    assert!(err);
    let (err, text) = m.tool(14, "no_such_tool", json!({"path": path}));
    assert!(err && text.contains("unknown tool"), "{text}");
    m.send_raw("this is not json");
    let r = m.recv();
    assert_eq!(r["error"]["code"], -32700);
    assert!(r["id"].is_null());
    let r = m.call(15, "no/such/method", json!({}));
    assert_eq!(r["error"]["code"], -32601);

    // Closing stdin ends the server cleanly.
    m.stdin.take();
    let status = m.child.wait().expect("wait");
    assert!(status.success(), "exit status {status}");

    // The analysis was persisted; a new session reuses it and sees the rename.
    let cached: Vec<_> = std::fs::read_dir(data.join("cache"))
        .expect("cache dir")
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "bin"))
        .collect();
    assert_eq!(cached.len(), 1, "one persisted analysis");
    let mut m = Mcp::start(&data);
    let (err, text) = m.tool(
        1,
        "list_functions",
        json!({"path": path, "filter": "renamed_by_test"}),
    );
    assert!(!err && text.contains(&addr), "{text}");
    drop(m);
    let _ = std::fs::remove_dir_all(&dir);
}

/// MCP over HTTP (`drishti mcp --http PORT`): initialize, list, call, and
/// a foreign browser origin is refused (P7.6).
#[test]
fn mcp_http_transport() {
    use std::io::{Read, Write};
    let dir = tmpdir("http");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("port");
    let mut child = Command::new(env!("CARGO_BIN_EXE_drishti"))
        .args(["mcp", "--http", &port.to_string(), "--data"])
        .arg(dir.join("data"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let post = |body: &str, origin: Option<&str>| -> Option<(u16, String)> {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
        let o = origin
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        write!(
            s,
            "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n{o}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .ok()?;
        let mut r = String::new();
        s.read_to_string(&mut r).ok()?;
        let code = r.split_whitespace().nth(1)?.parse().ok()?;
        Some((code, r.split("\r\n\r\n").nth(1).unwrap_or("").to_string()))
    };
    let t0 = std::time::Instant::now();
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let (code, body) = loop {
        if let Some(x) = post(init, None) {
            break x;
        }
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(20),
            "server did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("drishti"), "{body}");
    let (code, body) =
        post(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, None).expect("list");
    assert_eq!(code, 200);
    assert!(
        body.contains("verify_claim") && body.contains("emulate"),
        "{body}"
    );
    let (code, _) = post(
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        None,
    )
    .expect("notify");
    assert_eq!(code, 202);
    let (code, _) = post(init, Some("https://evil.example")).expect("origin");
    assert_eq!(code, 403, "a foreign origin is refused");
    let _ = child.kill();
    let _ = child.wait();
}

//! **App map**: the whole application explained from its own code.
//!
//! From the classes, methods and fields an app keeps (Objective-C/Swift
//! metadata, DEX), this builds:
//! - **areas** — the app's features, found from the words its own class
//!   names share (`RemoteMacController`, `RemoteSessionRow` → "Remote") or,
//!   on Android, from its packages (`com.app.feed.*` → "feed"); each with a
//!   plain title and what it holds (screens, logic, data);
//! - every class's **role** (screen, logic, data, event handler) and its
//!   key functions, each named in plain words (`connectToDevice:withTimeout:`
//!   → "Connect to device, with timeout"; `viewDidLoad` → "Runs when the
//!   screen has loaded");
//! - the **entry points**: where the app starts and how the system calls
//!   into it (launch, links, notifications, Android components);
//! - how much is the app's own code and which libraries make up the rest.
//!
//! Pure: callers feed [`ClassIn`] records and get an [`AppMap`].

use crate::libs;
use drishti_loader::util::ident_words;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Most areas shown.
const MAX_AREAS: usize = 24;
/// Classes listed per area (all are searchable through the index).
const AREA_CLASSES: usize = 60;
/// Key functions listed per class.
const KEY_METHODS: usize = 8;

/// One class as read from the app.
#[derive(Debug, Clone, Default)]
pub struct ClassIn {
    /// Index of the code file it is in.
    pub file: u32,
    pub name: String,
    /// (name, address; 0 when unknown, e.g. Java)
    pub methods: Vec<(String, u64)>,
    /// (name, declared type)
    pub fields: Vec<(String, Option<String>)>,
    pub java: bool,
    /// Superclass, when known.
    pub superclass: Option<String>,
}

/// A function with its plain-words name.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Func {
    pub name: String,
    pub plain: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub addr: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// A class, summarised.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClassOut {
    pub name: String,
    /// Name without module / package / vendor prefix, in words.
    pub label: String,
    /// `screen`, `logic`, `data`, `events`, `other`.
    pub role: String,
    pub file: u32,
    pub methods: usize,
    pub fields: usize,
    /// One sentence: what it is, from its name and role.
    pub summary: String,
    /// The functions that say most about what it does.
    pub key: Vec<Func>,
    /// What it keeps (its properties / variables), in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superclass: Option<String>,
}

/// A feature area of the app.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Area {
    pub id: String,
    pub title: String,
    /// What this part of the app does, in plain words.
    pub blurb: String,
    /// The shared word or package it was found from.
    pub key: String,
    pub classes: usize,
    pub functions: usize,
    /// Classes per role.
    pub roles: BTreeMap<String, usize>,
    /// The biggest classes (more via the index).
    pub top: Vec<ClassOut>,
}

/// Where the system calls into the app.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// `launch`, `link`, `notification`, `background`, `screen`, `service`,
    /// `receiver`, `provider`, `lifecycle`.
    pub kind: String,
    pub class: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub addr: u64,
    pub file: u32,
    pub plain: String,
}

/// Compact index entry for searching all classes: (name, area index or
/// -1, role, methods, fields, file).
pub type IndexRow = (String, i32, String, usize, usize, u32);

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AppMap {
    /// What the app is, in two or three sentences.
    pub story: Vec<String>,
    pub own_classes: usize,
    pub own_functions: usize,
    pub library_classes: usize,
    /// (library, purpose, classes)
    pub libraries: Vec<(String, String, usize)>,
    pub areas: Vec<Area>,
    pub entries: Vec<Entry>,
    /// Every own class, for search.
    pub index: Vec<IndexRow>,
    /// Notes on what could not be read.
    pub notes: Vec<String>,
}

// ---- words ------------------------------------------------------------------

/// Words too general to name a feature.
const GENERIC: &[&str] = &[
    "view",
    "views",
    "controller",
    "manager",
    "model",
    "cell",
    "delegate",
    "data",
    "source",
    "impl",
    "keys",
    "coding",
    "info",
    "config",
    "configuration",
    "service",
    "handler",
    "helper",
    "util",
    "utils",
    "utility",
    "provider",
    "factory",
    "builder",
    "wrapper",
    "base",
    "default",
    "state",
    "store",
    "type",
    "error",
    "request",
    "response",
    "result",
    "object",
    "protocol",
    "mock",
    "test",
    "swift",
    "objc",
    "app",
    "application",
    "core",
    "internal",
    "private",
    "extension",
    "context",
    "action",
    "event",
    "option",
    "value",
    "list",
    "collection",
    "table",
    "button",
    "label",
    "layout",
    "container",
    "node",
    "section",
    "header",
    "footer",
    "row",
    "kit",
    "cache",
    "queue",
    "task",
    "operation",
    "observer",
    "listener",
    "callback",
    "block",
    "closure",
    "payload",
    "parser",
    "encoder",
    "decoder",
    "mapper",
    "adapter",
    "presenter",
    "interactor",
    "router",
    "coordinator",
    "component",
    "scene",
    "window",
    "panel",
    "sheet",
    "dialog",
    "modal",
    "overlay",
    "bar",
    "menu",
    "field",
    "text",
    "image",
    "icon",
    "color",
    "style",
    "theme",
    "animation",
    "transition",
    "gesture",
    "modifier",
    "proxy",
    "box",
    "ref",
    "key",
    "map",
    "set",
    "array",
    "dict",
    "string",
    "number",
    "date",
    "time",
    "url",
    "file",
    "path",
    "the",
    "and",
    "for",
    "with",
    "from",
    "item",
    "content",
    "func",
    "init",
    "storage",
    "wrapped",
    "generic",
    "custom",
    "main",
    "root",
    "host",
    "hosting",
    "preview",
    "body",
    "some",
    "any",
    "shared",
    "common",
    "token",
    "record",
    "entry",
    "params",
    "param",
    "options",
    "status",
    "mode",
    "kind",
    "class",
    "struct",
    "enum",
    "case",
    "async",
    "sync",
    "handle",
    "client",
    "server",
    "result",
    "con",
    "cons",
    "api",
    "flipped",
    "new",
    "old",
    "get",
    "set",
    "abstract",
    "interface",
    "simple",
    "basic",
    "standard",
    "util",
    "support",
    "screen",
    "page",
    "activity",
    "fragment",
    "dto",
    "entity",
    "vo",
    "bean",
    "id",
    "ids",
    "name",
    "names",
    "all",
    "one",
    "two",
    "first",
    "last",
    "mac",
    "ios",
    "ns",
    "ui",
    "cg",
    "ca",
    "lambda",
    "companion",
    "anonymous",
    "default",
    "inner",
    "outer",
    "obj",
    "res",
    "string",
];

/// Feature words that mean the same thing.
fn canonical(w: &str) -> &str {
    match w {
        "login" | "signin" | "signup" | "logout" | "auth" | "authentication" | "authorization"
        | "oauth" | "credential" | "credentials" | "password" | "otp" => "auth",
        "account" | "accounts" | "profile" | "profiles" | "user" | "users" => "account",
        "purchase" | "purchases" | "payment" | "payments" | "billing" | "subscription"
        | "subscriptions" | "iap" | "checkout" | "paywall" | "store" | "storekit" => "payment",
        "chat" | "chats" | "message" | "messages" | "messaging" | "conversation"
        | "conversations" | "inbox" | "thread" | "threads" => "chat",
        "notification" | "notifications" | "push" | "apns" | "fcm" => "notification",
        "setting" | "preferences" | "preference" | "prefs" => "settings",
        "upload" | "download" | "downloads" | "uploads" | "transfer" => "transfer",
        "photo" | "photos" | "camera" | "gallery" => "camera",
        "video" | "videos" | "player" | "playback" | "media" => "media",
        "analytics" | "metrics" | "telemetry" | "logging" | "logger" | "log" | "logs" => "log",
        "network" | "networking" | "http" | "socket" | "websocket" | "connection"
        | "connections" | "connect" => "connection",
        "feed" | "timeline" | "posts" | "post" => "feed",
        "story" | "stories" => "story",
        "search" | "query" => "search",
        "map" | "maps" | "location" | "geo" => "location",
        other => other,
    }
}

/// Plain title and description for well-known feature words.
fn area_text(w: &str) -> Option<(&'static str, &'static str)> {
    Some(match w {
        "auth" => ("Sign-in", "Logging in, sign-up, passwords and sessions."),
        "account" => (
            "Accounts and profiles",
            "The user's account, profile and identity.",
        ),
        "payment" => (
            "Payments and subscriptions",
            "Purchases, subscriptions, the store and paywalls.",
        ),
        "chat" => (
            "Messaging",
            "Conversations: sending, receiving and showing messages.",
        ),
        "notification" => (
            "Notifications",
            "Push and local notifications: receiving them and acting on them.",
        ),
        "settings" => (
            "Settings",
            "Options the user can change, and where they are stored.",
        ),
        "transfer" => ("Uploads and downloads", "Moving files to and from servers."),
        "camera" => ("Camera and photos", "Taking, picking and showing pictures."),
        "media" => ("Video and audio", "Playing, recording or streaming media."),
        "log" => (
            "Logging and analytics",
            "Recording what happens in the app — for debugging or analytics.",
        ),
        "connection" => (
            "Connections",
            "Talking to servers and other devices: connecting, sending and receiving.",
        ),
        "feed" => ("Feed", "The scrolling list of posts and how it is loaded."),
        "story" => ("Stories", "Short posts that expire, and their viewers."),
        "search" => ("Search", "Finding things in the app."),
        "location" => ("Maps and location", "Where the device is, and maps."),
        "terminal" => ("Terminal", "A command-line terminal inside the app."),
        "remote" => ("Remote control", "Controlling or viewing another device."),
        "update" | "updater" | "appcast" => {
            ("App updates", "Checking for and installing new versions.")
        }
        "permission" => (
            "Permissions",
            "Asking for and checking access to protected things (camera, files, accessibility…).",
        ),
        "onboarding" => (
            "Onboarding",
            "The first-run screens that introduce the app.",
        ),
        "call" | "calls" | "voip" => ("Calls", "Voice and video calls."),
        "contact" | "contacts" => (
            "Contacts",
            "People in the address book or the app's contact list.",
        ),
        "group" | "groups" => ("Groups", "Group conversations or shared spaces."),
        "device" | "devices" => (
            "Devices",
            "The user's devices: listing, pairing, managing them.",
        ),
        "session" | "sessions" => (
            "Sessions",
            "Active sessions: starting, tracking and ending them.",
        ),
        "input" => ("Input", "Keyboard, mouse and touch input."),
        "display" | "screen" => ("Display", "Screens, windows and what is drawn on them."),
        "editor" => ("Editor", "Editing documents or content."),
        "document" | "documents" => ("Documents", "Opening, saving and managing documents."),
        "backup" => ("Backup", "Saving and restoring the user's data."),
        "crypto" | "encryption" | "cipher" | "key" => ("Encryption", "Keys and encryption."),
        "ad" | "ads" | "advert" => ("Ads", "Showing and measuring advertisements."),
        "status" => ("Status", "Status updates shared with contacts."),
        "reaction" | "reactions" => ("Reactions", "Emoji reactions to messages and posts."),
        "sticker" | "stickers" | "emoji" => {
            ("Stickers and emoji", "Stickers, emoji and their packs.")
        }
        "loader" => ("File loaders", "Reading file formats into the app."),
        "disassembler" | "disasm" | "assembly" => (
            "Disassembly",
            "Turning machine code into readable instructions.",
        ),
        "debugger" | "debug" => ("Debugger", "Running and inspecting programs step by step."),
        "shortcut" | "shortcuts" => ("Shortcuts", "Keyboard shortcuts and quick actions."),
        "palette" => ("Command palette", "Finding and running commands by name."),
        "command" | "commands" => ("Commands", "Actions the user can run."),
        "tab" => ("Tabs", "The app's tabs and navigation."),
        "widget" | "widgets" => ("Widgets", "Home-screen or sidebar widgets."),
        "sync" => ("Sync", "Keeping data the same across devices."),
        "share" | "sharing" => ("Sharing", "Sending content to other apps and people."),
        "privacy" => ("Privacy", "Privacy settings and controls."),
        "wallet" | "card" | "cards" => ("Wallet and cards", "Payment cards and wallets."),
        _ => return None,
    })
}

/// A class name without Swift's private-scope tags
/// (`Macky._4756…D6.RemoteInputNSView` → `Macky.RemoteInputNSView`).
pub fn clean_name(name: &str) -> String {
    if !name.contains("._") {
        return name.to_string();
    }
    name.split('.')
        .filter(|seg| {
            !(seg.len() == 33
                && seg.starts_with('_')
                && seg[1..].bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// The class name a reader would use: no Swift module, Java package, or
/// 2–3 letter vendor prefix.
fn short_name(name: &str, java: bool) -> String {
    let name = &clean_name(name);
    let base = if java {
        let s = name.rsplit('.').next().unwrap_or(name);
        s.rsplit('$').next().unwrap_or(s).to_string()
    } else {
        let n = name.split('(').next().unwrap_or(name);
        n.rsplit('.').next().unwrap_or(n).to_string()
    };
    // `WAChatList` → `ChatList` (a run of capitals then a capitalised word).
    let caps = base.bytes().take_while(u8::is_ascii_uppercase).count();
    if (3..=4).contains(&caps) && base.len() > caps + 2 {
        return base[caps - 1..].to_string();
    }
    base
}

fn label_of(short: &str) -> String {
    ident_words(short).join(" ")
}

/// Screen, logic, data or event handler, from how the name ends.
pub fn role_of(name: &str, superclass: Option<&str>) -> &'static str {
    let ws = ident_words(name);
    let last = ws.last().map(String::as_str).unwrap_or("");
    let sup = superclass.unwrap_or("").to_ascii_lowercase();
    let ui_super = [
        "uiview",
        "nsview",
        "uiviewcontroller",
        "nsviewcontroller",
        "nswindowcontroller",
        "activity",
        "fragment",
        "view",
        "uitableviewcell",
        "uicollectionviewcell",
    ];
    if ui_super.iter().any(|s| sup.ends_with(s)) {
        return "screen";
    }
    match last {
        _ if last == "model" && ws.iter().any(|w| w == "view") => "logic",
        "view" | "cell" | "sheet" | "dialog" | "tab" | "row" | "button" | "screen" | "page"
        | "panel" | "window" | "menu" | "bar" | "overlay" | "modifier" | "picker" | "field"
        | "label" | "popover" | "alert" | "toolbar" | "activity" | "fragment" | "layout"
        | "card" | "banner" | "badge" | "header" | "footer" | "item" | "onboarding" => "screen",
        "controller" if ws.iter().any(|w| w == "view" || w == "window") => "screen",
        "delegate" | "observer" | "listener" | "receiver" | "callback" | "handler"
        | "subscriber" | "watcher" => "events",
        "manager" | "service" | "controller" | "client" | "coordinator" | "provider" | "engine"
        | "processor" | "monitor" | "tracker" | "scheduler" | "router" | "repository"
        | "loader" | "worker" | "helper" | "util" | "utils" | "validator" | "parser"
        | "encoder" | "decoder" | "importer" | "exporter" | "store" | "cache" | "api"
        | "interactor" | "presenter" => "logic",
        "model" | "response" | "request" | "entry" | "info" | "state" | "config"
        | "configuration" | "settings" | "error" | "keys" | "mode" | "phase" | "status"
        | "type" | "kind" | "descriptor" | "payload" | "event" | "record" | "result" | "dto"
        | "entity" | "data" | "options" | "params" | "reason" | "permission" | "preferences" => {
            "data"
        }
        _ => "other",
    }
}

const ROLE_TEXT: &[(&str, &str)] = &[
    ("screen", "a screen or part of one"),
    ("logic", "logic that does the work"),
    ("data", "a data type the app passes around"),
    (
        "events",
        "code the system or other parts call when something happens",
    ),
    ("other", "a building block"),
];

/// Lifecycle and system callbacks with a fixed meaning.
fn known_method(name: &str) -> Option<&'static str> {
    Some(match name {
        "applicationDidFinishLaunching:" | "application:didFinishLaunchingWithOptions:" => {
            "Runs when the app has finished starting — the app's starting point"
        }
        "application:willFinishLaunchingWithOptions:" | "applicationWillFinishLaunching:" => {
            "Runs while the app is starting"
        }
        "applicationWillTerminate:" => "Runs when the app is about to quit",
        "applicationDidBecomeActive:" | "sceneDidBecomeActive:" => {
            "Runs when the app comes to the front"
        }
        "applicationWillResignActive:" | "sceneWillResignActive:" => {
            "Runs when the app is about to leave the front"
        }
        "applicationDidEnterBackground:" | "sceneDidEnterBackground:" => {
            "Runs when the app goes to the background"
        }
        "applicationWillEnterForeground:" | "sceneWillEnterForeground:" => {
            "Runs when the app comes back from the background"
        }
        "application:openURL:options:"
        | "application:openURLs:"
        | "scene:openURLContexts:"
        | "application:handleOpenURL:"
        | "application:openURL:sourceApplication:annotation:" => {
            "Opens a link sent to the app (another app, a web page or a notification)"
        }
        "application:continueUserActivity:restorationHandler:" | "scene:continueUserActivity:" => {
            "Continues something started on another device or a universal link"
        }
        "application:didReceiveRemoteNotification:fetchCompletionHandler:"
        | "application:didReceiveRemoteNotification:" => "Handles a push notification",
        "userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:" => {
            "Runs when the user taps a notification"
        }
        "userNotificationCenter:willPresentNotification:withCompletionHandler:" => {
            "Decides how a notification shows while the app is open"
        }
        "application:didRegisterForRemoteNotificationsWithDeviceToken:" => {
            "Receives the device's push-notification address"
        }
        "scene:willConnectToSession:options:" => {
            "Sets up a new window (scene) — where the first screen is created"
        }
        "applicationShouldTerminateAfterLastWindowClosed:" => {
            "Decides whether closing the last window quits the app"
        }
        "viewDidLoad" => "Runs when the screen has loaded — sets it up",
        "loadView" => "Creates the screen's view",
        "viewWillAppear:" => "Runs just before the screen appears",
        "viewDidAppear:" => "Runs when the screen has appeared",
        "viewWillDisappear:" => "Runs just before the screen goes away",
        "viewDidDisappear:" => "Runs when the screen has gone away",
        "viewDidLayoutSubviews" | "layoutSubviews" | "layout" => "Positions its parts on screen",
        "drawRect:" | "draw:" => "Draws it",
        "awakeFromNib" => "Finishes setting up after loading from the interface file",
        "windowDidLoad" => "Runs when the window has loaded — sets it up",
        "dealloc" | ".cxx_destruct" | "deinit" => "Cleans up when it is destroyed",
        "init" | "<init>" | ".cxx_construct" => "Creates it",
        "<clinit>" => "Sets up the class the first time it is used",
        "description" | "debugDescription" | "toString" => "Describes it as text (for debugging)",
        "hash" | "hashCode" => "Computes a number used to find it quickly",
        "isEqual:" | "equals" => "Checks whether it is the same as another",
        "copyWithZone:" => "Makes a copy",
        "encodeWithCoder:" => "Saves it so it can be restored later",
        "initWithCoder:" => "Restores it from saved data",
        "tableView:cellForRowAtIndexPath:"
        | "collectionView:cellForItemAtIndexPath:"
        | "onBindViewHolder" => "Fills each row of a list with data",
        "tableView:numberOfRowsInSection:"
        | "collectionView:numberOfItemsInSection:"
        | "numberOfRowsInTableView:"
        | "getItemCount" => "Says how many rows the list has",
        "tableView:didSelectRowAtIndexPath:" | "collectionView:didSelectItemAtIndexPath:" => {
            "Runs when a row is tapped"
        }
        "tableView:viewForTableColumn:row:" => "Builds each cell of a table",
        "observeValueForKeyPath:ofObject:change:context:" => "Reacts when a watched value changes",
        "mouseDown:" => "Handles a mouse click",
        "mouseDragged:" => "Handles a mouse drag",
        "mouseUp:" => "Handles the release of a mouse click",
        "keyDown:" => "Handles a key press",
        "scrollWheel:" => "Handles scrolling",
        "touchesBegan:withEvent:" => "Handles the start of a touch",
        "body" => "Describes what the screen shows (SwiftUI)",
        "main" => "The program's starting point",
        "onCreate" => "Runs when it is created — sets it up",
        "onCreateView" => "Builds the screen's layout",
        "onViewCreated" => "Runs after the screen's layout is built",
        "onStart" => "Runs when it becomes visible",
        "onResume" => "Runs when it comes to the front",
        "onPause" => "Runs when it leaves the front",
        "onStop" => "Runs when it is no longer visible",
        "onDestroy" => "Runs when it is destroyed",
        "onReceive" => "Runs when a broadcast message arrives",
        "onStartCommand" => "Runs when the service is started",
        "onBind" => "Runs when another component connects to the service",
        "onClick" => "Runs when it is clicked",
        "onMessageReceived" => "Handles a push message",
        "onNewToken" => "Receives a new push-notification address",
        "run" => "The work it does (often on a background thread)",
        "doInBackground" => "The work it does in the background",
        "invoke" | "invokeSuspend" => "The code of a Kotlin lambda or coroutine",
        _ => return None,
    })
}

fn sentence(words: &[String]) -> String {
    let s = words.join(" ");
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// A function name in plain words.
pub fn humanize(name: &str) -> String {
    if let Some(k) = known_method(name) {
        return k.to_string();
    }
    if name.starts_with("func.") || name.starts_with("sub_") || name.is_empty() {
        return "A function whose name was removed (open it to see what it does)".into();
    }
    // `$s…` mangled Swift, or very long generated names.
    if name.starts_with("$s") || name.starts_with("_$s") {
        return "A Swift function (compiler-generated name)".into();
    }
    let parts: Vec<&str> = name.split(':').filter(|p| !p.is_empty()).collect();
    let first = parts.first().copied().unwrap_or(name);
    let ws = ident_words(first);
    if ws.is_empty() {
        return name.to_string();
    }
    let rest: Vec<String> = parts[1..]
        .iter()
        .map(|p| {
            let w = ident_words(p);
            w.into_iter()
                .skip_while(|x| x == "with" || x == "and" || x == "for")
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|s| !s.is_empty())
        .collect();
    let tail = if rest.is_empty() {
        String::new()
    } else {
        format!(", with {}", rest.join(", "))
    };
    // Delegate-style `objectDidThing` / `objectWillThing`.
    if let Some(i) = ws.iter().position(|w| w == "did" || w == "will")
        && i + 1 < ws.len()
    {
        let who = ws[..i].join(" ");
        let when = if ws[i] == "did" { "after" } else { "before" };
        let what = ws[i + 1..].join(" ");
        let sp = if who.is_empty() { "" } else { " " };
        return format!("Runs {when} {who}{sp}{what}{tail}");
    }
    let w0 = ws[0].clone();
    let objtext = |from: usize, ws: &[String]| ws[from..].join(" ");
    match w0.as_str() {
        "set" if ws.len() > 1 => format!("Changes {}{tail}", objtext(1, &ws)),
        "get" if ws.len() > 1 => format!("Gets {}{tail}", objtext(1, &ws)),
        "is" | "has" | "should" | "can" | "was" | "needs" | "must" | "allows" | "supports"
            if ws.len() > 1 =>
        {
            format!("Checks whether it {w0} {}{tail}", objtext(1, &ws))
        }
        "on" | "handle" if ws.len() > 1 => format!("Handles {}{tail}", objtext(1, &ws)),
        "init" if ws.len() > 1 => {
            format!(
                "Creates it from {}{tail}",
                objtext(1, &ws).trim_start_matches("with ")
            )
        }
        "new" | "make" | "create" | "build" if ws.len() > 1 => {
            format!("Creates {}{tail}", objtext(1, &ws))
        }
        _ => {
            // `buttonTapped`, `saveClicked`, `didTapClose`.
            let n = ws.len();
            if n >= 2
                && matches!(
                    ws[n - 1].as_str(),
                    "tapped" | "clicked" | "pressed" | "selected" | "changed"
                )
            {
                let what = ws[..n - 1].join(" ");
                let ev = ws[n - 1].clone();
                return format!("Runs when {what} is {ev}{tail}");
            }
            if ws.len() == 1 && rest.is_empty() && !ACTION_VERBS.contains(&ws[0].as_str()) {
                // A getter: `connectionState` → "Gives the connection state".
                return format!("Gives the {}", ws[0]);
            }
            format!("{}{tail}", sentence(&ws))
        }
    }
}

/// Functions to skip when choosing a class's key functions.
fn boring(name: &str) -> bool {
    matches!(
        name,
        ".cxx_destruct"
            | ".cxx_construct"
            | "dealloc"
            | "init"
            | "<init>"
            | "<clinit>"
            | "description"
            | "debugDescription"
            | "hash"
            | "isEqual:"
            | "copyWithZone:"
            | "encodeWithCoder:"
            | "initWithCoder:"
            | "supportsSecureCoding"
            | "toString"
            | "hashCode"
            | "equals"
            | "class"
            | "superclass"
            | "zone"
    ) || name.starts_with("func.")
        || name.starts_with("set") && name.ends_with(':') && name.matches(':').count() == 1
}

const ACTION_VERBS: &[&str] = &[
    "start",
    "stop",
    "connect",
    "disconnect",
    "send",
    "receive",
    "load",
    "fetch",
    "save",
    "delete",
    "remove",
    "update",
    "sync",
    "upload",
    "download",
    "open",
    "close",
    "show",
    "hide",
    "present",
    "handle",
    "process",
    "request",
    "authenticate",
    "login",
    "logout",
    "sign",
    "register",
    "verify",
    "validate",
    "encrypt",
    "decrypt",
    "play",
    "pause",
    "record",
    "render",
    "draw",
    "parse",
    "export",
    "import",
    "share",
    "check",
    "refresh",
    "reload",
    "configure",
    "setup",
    "begin",
    "end",
    "finish",
    "cancel",
    "approve",
    "reject",
    "accept",
    "decline",
    "purchase",
    "restore",
    "schedule",
    "track",
    "log",
    "report",
    "capture",
    "stream",
    "encode",
    "decode",
    "compute",
    "calculate",
    "apply",
    "toggle",
    "select",
    "search",
    "filter",
];

fn method_score(name: &str) -> i32 {
    if boring(name) {
        return -100;
    }
    let w = ident_words(name.split(':').next().unwrap_or(name));
    let mut s = 0;
    if known_method(name).is_some() {
        s += 30;
    }
    if let Some(f) = w.first()
        && ACTION_VERBS.contains(&f.as_str())
    {
        s += 20;
    }
    if w.first()
        .is_some_and(|f| f == "is" || f == "has" || f == "should" || f == "get")
    {
        s -= 5;
    }
    s -= (name.len() as i32) / 25;
    s
}

fn class_summary(label: &str, role: &str, methods: &[(String, u64)]) -> String {
    let role_txt = ROLE_TEXT
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, t)| *t)
        .unwrap_or("a building block");
    let acts: Vec<String> = methods
        .iter()
        .filter(|(m, _)| {
            ident_words(m.split(':').next().unwrap_or(m))
                .first()
                .is_some_and(|w| ACTION_VERBS.contains(&w.as_str()))
        })
        .map(|(m, _)| ident_words(m.split(':').next().unwrap_or(m)).join(" "))
        .fold(Vec::new(), |mut v: Vec<String>, a| {
            if !v.contains(&a) {
                v.push(a);
            }
            v
        })
        .into_iter()
        .take(4)
        .collect();
    if acts.is_empty() {
        format!("\"{label}\" — {role_txt}.")
    } else {
        format!("\"{label}\" — {role_txt}; it can {}.", acts.join(", "))
    }
}

fn class_out(c: &ClassIn) -> ClassOut {
    let short = short_name(&c.name, c.java);
    let role = role_of(&short, c.superclass.as_deref());
    let mut ms: Vec<&(String, u64)> = c.methods.iter().collect();
    ms.sort_by_key(|(n, _)| std::cmp::Reverse(method_score(n)));
    let mut seen: Vec<&str> = Vec::new();
    let key: Vec<Func> = ms
        .iter()
        .filter(|(n, _)| method_score(n) > -100)
        .filter(|(n, _)| {
            if seen.contains(&n.as_str()) {
                false
            } else {
                seen.push(n.as_str());
                true
            }
        })
        .take(KEY_METHODS)
        .map(|(n, a)| Func {
            name: n.clone(),
            plain: humanize(n),
            addr: *a,
        })
        .collect();
    let label = label_of(&short);
    let mut holds: Vec<String> = Vec::new();
    for (f, _) in &c.fields {
        if matches!(
            f.as_str(),
            "hash" | "superclass" | "description" | "debugDescription"
        ) {
            continue;
        }
        let w = ident_words(f.trim_start_matches(['_', '$']));
        let w = w.join(" ");
        if !w.is_empty() && !holds.contains(&w) && holds.len() < 8 {
            holds.push(w);
        }
    }
    ClassOut {
        holds,
        summary: class_summary(&label, role, &c.methods),
        name: c.name.clone(),
        label,
        role: role.into(),
        file: c.file,
        methods: c.methods.len(),
        fields: c.fields.len(),
        key,
        superclass: c.superclass.clone(),
    }
}

/// Is this class the app's own code?
fn own(c: &ClassIn, file_lib: &dyn Fn(u32) -> Option<u16>) -> Option<u16> {
    file_lib(c.file).or_else(|| {
        if c.java {
            libs::by_java(&c.name)
        } else {
            libs::by_class(&c.name)
        }
    })
}

fn noise(name: &str) -> bool {
    name.contains("SWIFTPM_MODULE_BUNDLER")
        || name.ends_with("CodingKeys")
        || name.contains("::")
        || name.contains('<')
        || name.starts_with("_Tt")
        || name.starts_with("PodsDummy")
        || name.is_empty()
}

/// Feature words of a class: its name's words, minus generic ones, merged
/// with synonyms.
fn feature_words(short: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for w in ident_words(short) {
        if w.len() < 3 || w.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let w = w
            .strip_suffix('s')
            .filter(|s| s.len() > 3 && !s.ends_with('s'))
            .map(str::to_string)
            .unwrap_or(w);
        if GENERIC.contains(&w.as_str()) {
            continue;
        }
        let c = canonical(&w).to_string();
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// Android: the package a class belongs to, below the app's common root.
fn java_area(name: &str, root: &str) -> Option<String> {
    let rest = name.strip_prefix(root)?.trim_start_matches('.');
    let mut segs = rest.split('.').collect::<Vec<_>>();
    segs.pop(); // the class itself
    let seg = segs
        .into_iter()
        .find(|s| s.len() > 2 && !GENERIC.contains(s))?;
    Some(canonical(seg).to_string())
}

fn common_root(names: &[&str]) -> String {
    // The most common 2–3 segment package prefix among own classes.
    let mut counts: HashMap<String, usize> = HashMap::new();
    for n in names {
        let segs: Vec<&str> = n.split('.').collect();
        if segs.len() >= 4 {
            *counts.entry(segs[..3].join(".")).or_default() += 1;
        }
        if segs.len() >= 3 {
            *counts.entry(segs[..2].join(".")).or_default() += 1;
        }
    }
    let total = names.len().max(1);
    // Prefer the deeper root when it still covers most classes.
    let mut best: Option<(String, usize)> = None;
    for (k, n) in counts {
        if n * 3 < total {
            continue;
        }
        let better = match &best {
            None => true,
            Some((bk, bn)) => {
                k.matches('.').count() > bk.matches('.').count() && n * 2 >= *bn
                    || n > *bn && k.matches('.').count() == bk.matches('.').count()
            }
        };
        if better {
            best = Some((k, n));
        }
    }
    best.map(|b| b.0).unwrap_or_default()
}

/// Entry points among a class's methods.
fn entries_of(c: &ClassIn, out: &mut Vec<Entry>) {
    for (m, a) in &c.methods {
        let kind = match m.as_str() {
            "applicationDidFinishLaunching:"
            | "application:didFinishLaunchingWithOptions:"
            | "scene:willConnectToSession:options:"
            | "main" => "launch",
            "application:openURL:options:"
            | "application:openURLs:"
            | "scene:openURLContexts:"
            | "application:handleOpenURL:"
            | "application:continueUserActivity:restorationHandler:"
            | "application:openURL:sourceApplication:annotation:" => "link",
            "application:didReceiveRemoteNotification:fetchCompletionHandler:"
            | "application:didReceiveRemoteNotification:"
            | "userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:"
            | "userNotificationCenter:willPresentNotification:withCompletionHandler:"
            | "onMessageReceived" => "notification",
            "applicationDidEnterBackground:"
            | "applicationWillTerminate:"
            | "applicationDidBecomeActive:"
            | "applicationWillEnterForeground:" => "lifecycle",
            "application:performFetchWithCompletionHandler:"
            | "application:handleEventsForBackgroundURLSession:completionHandler:" => "background",
            _ => continue,
        };
        if out.len() < 200 {
            out.push(Entry {
                kind: kind.into(),
                class: c.name.clone(),
                method: m.clone(),
                addr: *a,
                file: c.file,
                plain: humanize(m),
            });
        }
    }
}

/// Android components from the manifest: (kind, class, launcher?).
pub type Component = (String, String, bool);

/// Build the map. `file_lib` gives the library a code file belongs to (a
/// known framework), `components` the Android manifest's components.
pub fn build(
    classes: &[ClassIn],
    file_lib: &dyn Fn(u32) -> Option<u16>,
    components: &[Component],
    app_name: &str,
) -> AppMap {
    let mut m = AppMap::default();
    // radare2 lists a Swift class from both its Objective-C and Swift
    // metadata: merge records of the same class in the same file.
    let mut merged: Vec<ClassIn> = Vec::with_capacity(classes.len());
    let mut at: HashMap<(u32, String), usize> = HashMap::new();
    for c in classes {
        let key = (c.file, clean_name(&c.name));
        match at.get(&key) {
            Some(&i) => {
                let m = &mut merged[i];
                for x in &c.methods {
                    if !m
                        .methods
                        .iter()
                        .any(|y| y.0 == x.0 && (y.1 == x.1 || x.1 == 0))
                    {
                        m.methods.push(x.clone());
                    }
                }
                for x in &c.fields {
                    if !m.fields.iter().any(|y| y.0 == x.0) {
                        m.fields.push(x.clone());
                    }
                }
                if m.superclass.is_none() {
                    m.superclass = c.superclass.clone();
                }
            }
            None => {
                at.insert(key.clone(), merged.len());
                let mut c2 = c.clone();
                c2.name = key.1;
                merged.push(c2);
            }
        }
    }
    let classes = &merged;
    let mut lib_counts: BTreeMap<u16, usize> = BTreeMap::new();
    let mut mine: Vec<&ClassIn> = Vec::new();
    for c in classes {
        if noise(&c.name) {
            continue;
        }
        match own(c, file_lib) {
            Some(l) => *lib_counts.entry(l).or_default() += 1,
            None => mine.push(c),
        }
    }
    m.own_classes = mine.len();
    m.own_functions = mine.iter().map(|c| c.methods.len()).sum();
    m.library_classes = lib_counts.values().sum();
    let mut libsv: Vec<(String, String, usize)> = lib_counts
        .into_iter()
        .map(|(l, n)| {
            (
                libs::get(l).name.to_string(),
                libs::get(l).purpose.to_string(),
                n,
            )
        })
        .collect();
    libsv.sort_by_key(|l| std::cmp::Reverse(l.2));
    m.libraries = libsv;

    // Area key of each own class.
    let java = mine.first().is_some_and(|c| c.java);
    let mut keys: Vec<Vec<String>> = Vec::with_capacity(mine.len());
    let root = if java {
        common_root(&mine.iter().map(|c| c.name.as_str()).collect::<Vec<_>>())
    } else {
        String::new()
    };
    for c in &mine {
        let mut k = Vec::new();
        if java && let Some(a) = java_area(&c.name, &root) {
            k.push(a);
        }
        k.extend(feature_words(&short_name(&c.name, c.java)));
        keys.push(k);
    }
    // Document frequency of each key; choose the areas.
    // The app's own name is in many class names but names no feature.
    let app_words: Vec<String> = ident_words(app_name)
        .into_iter()
        .map(|w| canonical(&w).to_string())
        .collect();
    let mut df: HashMap<&str, usize> = HashMap::new();
    for k in &keys {
        for w in k.iter().filter(|w| !app_words.contains(w)) {
            *df.entry(w.as_str()).or_default() += 1;
        }
    }
    let min = (mine.len() / 200).max(3);
    let mut cands: Vec<(&str, usize)> = df.into_iter().filter(|(_, n)| *n >= min).collect();
    cands.sort_by(|a, b| {
        // Known feature words first among similar counts.
        let ka = area_text(a.0).is_some() as usize;
        let kb = area_text(b.0).is_some() as usize;
        (b.1 + kb * b.1 / 2)
            .cmp(&(a.1 + ka * a.1 / 2))
            .then(a.0.cmp(b.0))
    });
    let chosen: Vec<String> = cands
        .into_iter()
        .take(MAX_AREAS)
        .map(|(w, _)| w.to_string())
        .collect();
    let rank: HashMap<&str, usize> = chosen
        .iter()
        .enumerate()
        .map(|(i, w)| (w.as_str(), i))
        .collect();
    // Each class goes to its best-ranked area word (Java: its package first).
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); chosen.len()];
    let mut other: Vec<usize> = Vec::new();
    let mut area_of = vec![-1i32; mine.len()];
    for (i, k) in keys.iter().enumerate() {
        let pick = if java && k.first().is_some_and(|w| rank.contains_key(w.as_str())) {
            k.first().and_then(|w| rank.get(w.as_str()).copied())
        } else {
            k.iter().filter_map(|w| rank.get(w.as_str()).copied()).min()
        };
        match pick {
            Some(a) => {
                members[a].push(i);
                area_of[i] = a as i32;
            }
            None => other.push(i),
        }
    }
    for (ai, w) in chosen.iter().enumerate() {
        let idx = &members[ai];
        if idx.is_empty() {
            continue;
        }
        let mut roles: BTreeMap<String, usize> = BTreeMap::new();
        let mut fns = 0;
        for &i in idx {
            let short = short_name(&mine[i].name, mine[i].java);
            *roles
                .entry(role_of(&short, mine[i].superclass.as_deref()).to_string())
                .or_default() += 1;
            fns += mine[i].methods.len();
        }
        let mut sorted: Vec<usize> = idx.clone();
        sorted.sort_by_key(|&i| std::cmp::Reverse(mine[i].methods.len() + mine[i].fields.len()));
        let top: Vec<ClassOut> = sorted
            .iter()
            .take(AREA_CLASSES)
            .map(|&i| class_out(mine[i]))
            .collect();
        let (title, blurb) = match area_text(w) {
            Some((t, b)) => (t.to_string(), b.to_string()),
            None => {
                let mut t = w.clone();
                if let Some(f) = t.get_mut(0..1) {
                    f.make_ascii_uppercase();
                }
                let ex: Vec<String> = top
                    .iter()
                    .take(3)
                    .map(|c| short_name(&c.name, c.name.contains('.') && !c.name.contains('(')))
                    .collect();
                (t, format!("Classes such as {}.", ex.join(", ")))
            }
        };
        let parts: Vec<String> = ["screen", "logic", "data", "events"]
            .iter()
            .filter_map(|r| {
                roles.get(*r).map(|n| {
                    format!(
                        "{n} {}",
                        match *r {
                            "screen" =>
                                if *n == 1 {
                                    "screen part"
                                } else {
                                    "screen parts"
                                },
                            "logic" => "logic classes",
                            "data" => "data types",
                            _ => "event handlers",
                        }
                    )
                })
            })
            .collect();
        let blurb = if parts.is_empty() {
            blurb
        } else {
            format!("{blurb} {}.", parts.join(", "))
        };
        m.areas.push(Area {
            id: w.clone(),
            title,
            blurb,
            key: w.clone(),
            classes: idx.len(),
            functions: fns,
            roles,
            top,
        });
    }
    m.areas.sort_by_key(|a| std::cmp::Reverse(a.classes));
    // Re-map area indices after sorting.
    let pos: HashMap<String, i32> = m
        .areas
        .iter()
        .enumerate()
        .map(|(i, a)| (a.id.clone(), i as i32))
        .collect();
    if !other.is_empty() {
        let mut sorted = other.clone();
        sorted.sort_by_key(|&i| std::cmp::Reverse(mine[i].methods.len() + mine[i].fields.len()));
        let fns = other.iter().map(|&i| mine[i].methods.len()).sum();
        let mut roles: BTreeMap<String, usize> = BTreeMap::new();
        for &i in &other {
            let short = short_name(&mine[i].name, mine[i].java);
            *roles
                .entry(role_of(&short, mine[i].superclass.as_deref()).to_string())
                .or_default() += 1;
        }
        m.areas.push(Area {
            id: "other".into(),
            title: "Everything else".into(),
            blurb: "Classes that share no feature word with others (often general helpers).".into(),
            key: String::new(),
            classes: other.len(),
            functions: fns,
            roles,
            top: sorted
                .iter()
                .take(AREA_CLASSES)
                .map(|&i| class_out(mine[i]))
                .collect(),
        });
    }
    let other_pos = m.areas.len() as i32 - 1;
    for (i, c) in mine.iter().enumerate() {
        let a = if area_of[i] >= 0 {
            pos.get(&chosen[area_of[i] as usize]).copied().unwrap_or(-1)
        } else if !other.is_empty() {
            other_pos
        } else {
            -1
        };
        let short = short_name(&c.name, c.java);
        if m.index.len() < 300_000 {
            m.index.push((
                c.name.clone(),
                a,
                role_of(&short, c.superclass.as_deref()).to_string(),
                c.methods.len(),
                c.fields.len(),
                c.file,
            ));
        }
        entries_of(c, &mut m.entries);
    }
    // Android components (from the manifest).
    for (kind, class, launcher) in components {
        let plain = match (kind.as_str(), launcher) {
            ("activity", true) => {
                "The first screen — opens when the user taps the app icon".to_string()
            }
            ("activity", false) => "A screen".to_string(),
            ("service", _) => "Work that runs in the background".to_string(),
            ("receiver", _) => {
                "Reacts to system or app broadcasts (boot, network changes, pushes…)".to_string()
            }
            ("provider", _) => "Shares data with other apps".to_string(),
            ("application", _) => "Created first, before any screen — app-wide setup".to_string(),
            _ => kind.clone(),
        };
        let k = match (kind.as_str(), launcher) {
            ("activity", true) | ("application", _) => "launch",
            ("activity", false) => "screen",
            (k, _) => k,
        };
        if m.entries.len() < 400 {
            m.entries.push(Entry {
                kind: k.to_string(),
                class: class.clone(),
                method: String::new(),
                addr: 0,
                file: 0,
                plain,
            });
        }
    }
    m.entries.sort_by_key(|e| match e.kind.as_str() {
        "launch" => 0,
        "link" => 1,
        "notification" => 2,
        "lifecycle" => 3,
        "background" => 4,
        "screen" => 5,
        _ => 6,
    });

    tell(&mut m, app_name);
    if java && root.is_empty() && m.own_classes > 50 {
        m.notes.push("Class and package names look obfuscated (shortened by the developer's build tools), so areas are rough; text the code uses and the manifest still tell what it does.".into());
    }
    m
}

/// Write [`AppMap::story`] from the map (call again after changing the
/// library counts).
pub fn tell(m: &mut AppMap, app_name: &str) {
    m.story.clear();
    let named: Vec<String> = m
        .areas
        .iter()
        .filter(|a| a.id != "other")
        .take(6)
        .map(|a| a.title.to_lowercase())
        .collect();
    let total = m.own_classes + m.library_classes;
    if m.own_classes > 0 {
        m.story.push(format!(
            "{app_name}'s own code has {} classes with {} functions{}.",
            m.own_classes,
            m.own_functions,
            if total > m.own_classes {
                format!(
                    " — {}% of the classes in the app; the rest come from {} librar{}",
                    m.own_classes * 100 / total.max(1),
                    m.libraries.len(),
                    if m.libraries.len() == 1 { "y" } else { "ies" }
                )
            } else {
                String::new()
            }
        ));
    }
    if !named.is_empty() {
        m.story
            .push(format!("Its main parts: {}.", named.join(", ")));
    }
    if let Some(e) = m.entries.iter().find(|e| e.kind == "launch") {
        m.story.push(format!(
            "It starts in {}{}.",
            short_name(&e.class, false),
            if e.method.is_empty() {
                String::new()
            } else {
                format!(" ({})", e.method)
            }
        ));
    }
    if !m.libraries.is_empty() {
        let l: Vec<String> = m
            .libraries
            .iter()
            .take(5)
            .map(|(n, p, _)| format!("{n} ({p})"))
            .collect();
        m.story.push(format!("Built on: {}.", l.join(", ")));
    }
}

/// Search the index: classes whose name contains `q` (case-insensitive),
/// optionally within one area.
pub fn search<'a>(m: &'a AppMap, q: &str, area: Option<i32>, limit: usize) -> Vec<&'a IndexRow> {
    let ql = q.to_ascii_lowercase();
    m.index
        .iter()
        .filter(|r| area.is_none_or(|a| r.1 == a))
        .filter(|r| ql.is_empty() || r.0.to_ascii_lowercase().contains(&ql))
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_words() {
        assert_eq!(
            humanize("connectToDevice:withTimeout:"),
            "Connect to device, with timeout"
        );
        assert_eq!(
            humanize("viewDidLoad"),
            "Runs when the screen has loaded — sets it up"
        );
        assert_eq!(humanize("setConnectionState:"), "Changes connection state");
        assert_eq!(humanize("connect"), "Connect");
        assert_eq!(humanize("makeBackingLayer"), "Creates backing layer");
        assert_eq!(humanize("initWithFrame:"), "Creates it from frame");
        assert_eq!(humanize("isConnected"), "Checks whether it is connected");
        assert_eq!(
            humanize("closeButtonTapped:"),
            "Runs when close button is tapped"
        );
        assert_eq!(humanize("sessionDidEnd"), "Runs after session end");
        assert_eq!(humanize("connectionState"), "Connection state");
        assert!(humanize("func.10002a").contains("removed"));
        assert_eq!(humanize("onCreate"), "Runs when it is created — sets it up");
    }

    #[test]
    fn roles() {
        assert_eq!(role_of("RemoteSessionRow", None), "screen");
        assert_eq!(role_of("ConnectionManager", None), "logic");
        assert_eq!(role_of("DevicesResponse", None), "data");
        assert_eq!(role_of("AppDelegate", None), "events");
        assert_eq!(role_of("DevicesTabViewModel", None), "logic");
        assert_eq!(role_of("Foo", Some("UIViewController")), "screen");
    }

    fn c(name: &str, methods: &[&str]) -> ClassIn {
        ClassIn {
            file: 0,
            name: name.into(),
            methods: methods
                .iter()
                .enumerate()
                .map(|(i, m)| (m.to_string(), 0x1000 + i as u64))
                .collect(),
            fields: Vec::new(),
            java: false,
            superclass: None,
        }
    }

    #[test]
    fn areas_entries_and_libraries() {
        let classes = vec![
            c(
                "Macky.AppDelegate",
                &["applicationDidFinishLaunching:", "application:openURLs:"],
            ),
            c(
                "Macky.ConnectionManager",
                &["connect", "disconnect", "sendMessage:"],
            ),
            c("Macky.ConnectionLogEntry", &[]),
            c("Macky.ConnectionStatus", &[]),
            c("Macky.ConnectionsView", &["body"]),
            c("Macky.AuthService", &["signIn", "signOut"]),
            c("Macky.AuthView", &["body"]),
            c("Macky.EmailAuthSheet", &["body"]),
            c("Macky.LoginButton", &[]),
            c("Macky.RemoteSessionRow", &[]),
            c("FirebaseAuth.User", &["uid"]),
            c("GULSwizzler", &[]),
            c("Macky.Macky.CodingKeys", &[]),
        ];
        let m = build(&classes, &|_| None, &[], "Macky");
        assert_eq!(m.own_classes, 10);
        assert_eq!(m.library_classes, 2);
        let titles: Vec<&str> = m.areas.iter().map(|a| a.title.as_str()).collect();
        assert!(titles.contains(&"Connections"), "{titles:?}");
        assert!(titles.contains(&"Sign-in"), "{titles:?}");
        let conn = m
            .areas
            .iter()
            .find(|a| a.id == "connection")
            .expect("connection");
        assert_eq!(conn.classes, 4);
        assert_eq!(conn.top[0].name, "Macky.ConnectionManager");
        assert_eq!(conn.top[0].role, "logic");
        assert!(conn.top[0].key.iter().any(|f| f.plain == "Connect"));
        let auth = m.areas.iter().find(|a| a.id == "auth").expect("auth");
        assert_eq!(auth.classes, 4, "login merges with auth");
        assert_eq!(m.entries[0].kind, "launch");
        assert_eq!(m.entries[0].method, "applicationDidFinishLaunching:");
        assert!(m.entries.iter().any(|e| e.kind == "link"));
        assert!(
            m.story.iter().any(|s| s.contains("starts in AppDelegate")),
            "{:?}",
            m.story
        );
        assert!(search(&m, "auth", None, 10).len() >= 3);
    }

    #[test]
    fn java_areas_by_package() {
        let mut v = Vec::new();
        for (pkg, n) in [("feed", 6), ("chat", 5), ("settings", 4)] {
            for i in 0..n {
                v.push(ClassIn {
                    name: format!("com.example.app.{pkg}.Thing{i}"),
                    java: true,
                    methods: vec![("onCreate".into(), 0)],
                    ..Default::default()
                });
            }
        }
        v.push(ClassIn {
            name: "androidx.recyclerview.widget.GapWorker".into(),
            java: true,
            ..Default::default()
        });
        let comps = vec![(
            "activity".to_string(),
            "com.example.app.feed.Thing0".to_string(),
            true,
        )];
        let m = build(&v, &|_| None, &comps, "App");
        let ids: Vec<&str> = m.areas.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(&ids[..3], ["feed", "chat", "settings"]);
        assert_eq!(m.library_classes, 1);
        assert_eq!(m.entries[0].kind, "launch");
    }
}

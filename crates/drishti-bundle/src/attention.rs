//! The **attention map**: which parts of an app's code implement known
//! engagement mechanics — the endless feed, autoplay, prefetching the next
//! video, pull-to-refresh, notification nudges, badges, streaks — and which
//! measure your attention and report it back (time spent, watch time,
//! on-screen impressions, scroll behaviour), plus the remote experiments and
//! ranking that tune all of it.
//!
//! Evidence is found **by name**. Compiled apps keep the names of their
//! Objective-C/Swift classes, methods and instance variables, and Android
//! apps keep string literals (analytics event names, experiment names)
//! even when obfuscated. Each name is split into words
//! (`logImpressionIfNeeded` → `log impression if needed`) and matched
//! against a catalogue of word patterns per mechanic.
//!
//! A name alone is easy to misread, so three checks decide what counts:
//!
//! 1. **Context.** Ambiguous words (`suggested`, `recommended`, `prefetch`,
//!    `last seen`, `experiment`) only count when the same name — or its
//!    class — also talks about content (`suggestedPosts`, `prefetchNextVideo`,
//!    `FeedViewController.refreshControl`). `suggestedTimeout` and
//!    `recommended_probe_size` do not count. Technical words (`bitrate`,
//!    `packet`, `ecdsa`, `timeout`…) veto a match.
//! 2. **Origin.** Each name is placed in the app's own code or in a known
//!    library ([`crate::libs`]). WebRTC's "experiments", Sparkle's
//!    "sparkle" and Firebase sign-in's "suggestedTimeout" are not the app's
//!    design and are set aside (and listed, so the user can check). Libraries
//!    that exist for engagement — analytics, push campaigns, A/B testing —
//!    do count.
//! 3. **Weight.** Every mechanic gets a score from its evidence (code names
//!    weigh more than text, specific names more than ambiguous ones, one
//!    class cannot dominate) and a confidence: clear, likely or a weak hint.
//!    The app gets an overall verdict from its core mechanics; features most
//!    apps have (badges, push, analytics, haptics) do not make it
//!    "attention-seeking" on their own.
//!
//! This module is pure: callers feed it [`Evidence`] (from a class dump, a
//! DEX scan, strings) and get a [`Report`].

use crate::libs;
use drishti_loader::util::ident_words;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// Most evidence items kept per mechanic (the total is still counted).
pub const MAX_EVIDENCE: usize = 400;
/// A mechanic is "clear" from this score, "likely" from [`LIKELY`].
pub const CLEAR: u32 = 12;
pub const LIKELY: u32 = 5;
/// Most a single class (or name) adds to a mechanic's score.
const OWNER_CAP: u32 = 10;
/// `matched` of evidence that counts only because its class's name matched.
pub const MEMBER: &str = "member of a matching class";

/// A group of mechanics, shown together.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Group {
    pub id: &'static str,
    pub title: &'static str,
    pub blurb: &'static str,
}

/// One engagement mechanic and how to recognise it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Mechanic {
    pub id: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    /// What it is, in plain words.
    pub what: &'static str,
    /// Why it holds attention.
    pub why: &'static str,
    /// Found in most apps (badges, push, analytics, experiments, haptics):
    /// not by itself a sign of engagement-driven design.
    pub common: bool,
    /// Word patterns; a trailing `*` is a prefix match on the last word; a
    /// leading `?` marks an ambiguous pattern that needs [`Mechanic::context`]
    /// — or, when it ends in `{word word…}`, one of those words.
    #[serde(skip)]
    pub patterns: &'static [&'static str],
    /// Names containing any of these word sequences are not evidence.
    #[serde(skip)]
    pub exclude: &'static [&'static str],
    /// Words one of which must also appear in the name or its class for an
    /// ambiguous pattern to count. Empty: [`CONTENT`].
    #[serde(skip)]
    pub context: &'static [&'static str],
}

pub const GROUPS: &[Group] = &[
    Group {
        id: "scroll",
        title: "Keeps you scrolling",
        blurb: "Design that removes natural stopping points.",
    },
    Group {
        id: "measure",
        title: "Measures your attention",
        blurb: "What the app records about how you look, watch and scroll — the signals sent back to the ranking system.",
    },
    Group {
        id: "return",
        title: "Pulls you back in",
        blurb: "Cues that bring you back to the app.",
    },
    Group {
        id: "remote",
        title: "Tuned remotely",
        blurb: "Ranking and experiments controlled from the company's servers.",
    },
    Group {
        id: "reward",
        title: "Feels rewarding",
        blurb: "Small rewards that reinforce actions.",
    },
];

/// Things a feed is made of. An ambiguous name counts when one of these is
/// nearby (`loadMoreItems`, `rankFeed`, `suggestedAccounts`).
pub const CONTENT: &[&str] = &[
    "feed",
    "post",
    "story",
    "stories",
    "reel",
    "video",
    "clip",
    "media",
    "content",
    "timeline",
    "tweet",
    "photo",
    "shorts",
    "explore",
    "discover",
    "trending",
    "creator",
    "user",
    "account",
    "friend",
    "people",
    "follower",
    "following",
    "profile",
    "product",
    "live",
    "broadcast",
    "stream",
    "music",
    "song",
    "article",
    "news",
    "channel",
    "candidate",
    "comment",
    "hashtag",
    "topic",
];

/// Technical words: a name containing one is about plumbing, not people.
const TECH: &[&str] = &[
    "bitrate",
    "codec",
    "packet",
    "packets",
    "rtp",
    "rtcp",
    "rtc",
    "socket",
    "jitter",
    "aec",
    "apm",
    "agc",
    "sdp",
    "dtls",
    "ssl",
    "tls",
    "ecdsa",
    "rsa",
    "cert",
    "certificate",
    "crypto",
    "cipher",
    "mutex",
    "gpu",
    "shader",
    "texture",
    "sqlite",
    "probe",
    "encoder",
    "decoder",
    "keychain",
    "timeout",
    "gc",
    "heap",
    "malloc",
    "cpu",
    "kernel",
    "dns",
    "tcp",
    "udp",
    "ipc",
    "vsync",
    "x509",
    "asn1",
    "pem",
    "vnc",
    "rdp",
    "pcm",
    "nearend",
    "farend",
    "echo",
];

const C_AUTOPLAY: &[&str] = &[
    "video", "media", "reel", "story", "stories", "feed", "clip", "gif", "carousel", "preview",
    "post",
];
const C_PREFETCH: &[&str] = &[
    "video", "media", "post", "feed", "story", "stories", "reel", "clip", "content", "next",
    "timeline", "upcoming",
];
const C_TIME: &[&str] = &[
    "app",
    "user",
    "usage",
    "foreground",
    "engagement",
    "analytics",
    "surface",
    "screen",
    "activity",
    "tab",
    "view",
    "metric",
    "metrics",
    "tracker",
    "feed",
    "post",
    "story",
    "stories",
    "reel",
    "video",
    "media",
    "content",
];
const C_WATCH: &[&str] = &[
    "log",
    "logged",
    "logging",
    "track",
    "tracking",
    "tracker",
    "tracked",
    "report",
    "event",
    "analytics",
    "metric",
    "signal",
    "impression",
    "ranking",
    "engagement",
    "feed",
    "reel",
    "story",
    "stories",
    "ad",
    "rate",
    "percent",
];
const C_SEEN: &[&str] = &[
    "feed", "post", "story", "stories", "reel", "video", "clip", "media", "item", "content",
    "timeline", "product", "ad", "log", "logger", "logging", "track", "tracking", "tracker",
    "event", "seen", "count", "time", "viewed", "logged", "sent", "duration",
];
const C_SCROLL: &[&str] = &[
    "feed",
    "post",
    "story",
    "stories",
    "reel",
    "video",
    "content",
    "timeline",
    "log",
    "logger",
    "logging",
    "track",
    "tracking",
    "tracker",
    "analytics",
    "metric",
    "signal",
];
const C_BEHAVIOUR: &[&str] = &[
    "user",
    "analytics",
    "engagement",
    "funnel",
    "tap",
    "click",
    "navigation",
    "nav",
    "impression",
    "interaction",
    "feed",
    "product",
    "logger",
    "log",
];
const C_RETURN: &[&str] = &[
    "user",
    "users",
    "retention",
    "inactive",
    "engagement",
    "reminder",
    "remind",
    "digest",
    "daily",
    "streak",
    "marketing",
    "campaign",
    "dormant",
    "lapsed",
    "comeback",
    "return",
    "reactivation",
    "promo",
    "promotion",
    "growth",
];
const C_BADGE: &[&str] = &[
    "count",
    "unread",
    "notification",
    "tab",
    "icon",
    "red",
    "new",
    "activity",
    "inbox",
    "dot",
    "number",
    "unseen",
    "app",
];
const C_FOMO: &[&str] = &[
    "story",
    "stories",
    "post",
    "reel",
    "broadcast",
    "snap",
    "status",
    "content",
    "user",
    "contact",
    "friend",
    "presence",
    "online",
    "peer",
    "stream",
];
const C_EXPERIMENT: &[&str] = &[
    "user",
    "group",
    "variant",
    "bucket",
    "treatment",
    "cohort",
    "exposure",
    "flag",
    "layer",
    "universe",
    "holdout",
    "ab",
    "assignment",
    "gk",
    "qe",
];
const C_RANK: &[&str] = &[
    "feed",
    "post",
    "story",
    "stories",
    "reel",
    "video",
    "clip",
    "media",
    "content",
    "timeline",
    "tweet",
    "photo",
    "shorts",
    "explore",
    "discover",
    "trending",
    "creator",
    "user",
    "account",
    "friend",
    "people",
    "follower",
    "profile",
    "product",
    "live",
    "music",
    "song",
    "article",
    "news",
    "channel",
    "candidate",
    "comment",
    "hashtag",
    "topic",
    "score",
    "model",
    "ml",
    "signal",
    "ranker",
    "status",
    "booster",
    "page",
    "tab",
    "fyp",
];
const C_REWARD: &[&str] = &[
    "feedback",
    "like",
    "haptic",
    "success",
    "tap",
    "animation",
    "effect",
    "emitter",
    "particle",
    "milestone",
    "achievement",
    "confetti",
    "streak",
    "reward",
];

pub const MECHANICS: &[Mechanic] = &[
    // ---- keeps you scrolling
    Mechanic {
        id: "endless_feed",
        group: "scroll",
        title: "Endless feed",
        what: "More posts are fetched automatically as you get near the bottom, so the list never ends.",
        why: "There is no natural stopping point — you never reach an \"end\" that would prompt you to put the phone down.",
        common: false,
        patterns: &[
            "infinite scroll*",
            "infinite feed",
            "infinite list",
            "endless feed",
            "endless scroll*",
            "next max id",
            "tail load*",
            "bottom of feed",
            "?endless*",
            "?load more",
            "?loading more",
            "?fetch more",
            "?fetch next",
            "?load next",
            "?next page",
            "?paginat*",
            "?has more",
            "?more available",
            "?load older",
            "?near end",
            "?near bottom",
            "?end of list",
        ],
        exclude: &["has more than"],
        context: &[],
    },
    Mechanic {
        id: "autoplay",
        group: "scroll",
        title: "Autoplay and auto-advance",
        what: "Videos start, loop or move on to the next one by themselves.",
        why: "It removes the decision to keep watching: the default is always \"more\".",
        common: false,
        patterns: &[
            "autoplay*",
            "auto play*",
            "auto advance*",
            "autoadvance*",
            "next video",
            "next reel",
            "auto next",
            "auto replay",
            "auto loop*",
            "?play next",
            "?auto scroll*",
            "?autoscroll*",
            "?loop count",
            "?looping",
        ],
        exclude: &[],
        context: C_AUTOPLAY,
    },
    Mechanic {
        id: "prefetch",
        group: "scroll",
        title: "Next item is already loaded",
        what: "Upcoming posts and videos are downloaded before you reach them.",
        why: "No waiting means no friction: every swipe pays off instantly, so it is easy to keep going.",
        common: false,
        patterns: &[
            "?prefetch*",
            "?preload*",
            "?precache*",
            "?pre fetch*",
            "?pre load*",
            "?prewarm*",
        ],
        exclude: &[
            "relationship key paths for prefetching",
            "prefetching relationships",
        ],
        context: C_PREFETCH,
    },
    Mechanic {
        id: "refresh",
        group: "scroll",
        title: "Pull-to-refresh and \"new posts\"",
        what: "Pulling down fetches something new; a \"new posts\" pill invites you back to the top.",
        why: "Works like a slot-machine lever: sometimes there is something new, sometimes not — an unpredictable reward.",
        common: false,
        patterns: &[
            "pull to refresh",
            "pull refresh",
            "new posts",
            "new post pill",
            "new stories",
            "refresh pill",
            "new items pill",
            "?refresh control",
            "?swipe refresh*",
            "?new content",
        ],
        exclude: &[],
        context: &[],
    },
    Mechanic {
        id: "caught_up",
        group: "scroll",
        title: "\"You're all caught up\"",
        what: "The marker shown when you have seen everything new — and what is shown after it.",
        why: "Shows the designers know where a natural stop is; anything below it is extra content to keep you going.",
        common: false,
        patterns: &[
            "all caught up",
            "end of feed",
            "suggested posts",
            "?caught up",
            "?end of new",
        ],
        exclude: &[],
        context: &[],
    },
    // ---- measures your attention
    Mechanic {
        id: "time_spent",
        group: "measure",
        title: "Time-spent tracking",
        what: "Records how long you use the app, each session and each screen.",
        why: "Time spent is a core signal: the system learns what keeps you longest and shows more of it.",
        common: false,
        patterns: &[
            "time spent",
            "timespent*",
            "time in app",
            "time on screen",
            "time on surface",
            "surface time",
            "foreground time",
            "foreground duration",
            "usage time",
            "user activity session",
            "?screen time",
            "?active time",
            "?session duration",
            "?session length",
            "?session summary",
            "?dwell*",
            "?linger*",
            "?last activity time",
        ],
        exclude: &[],
        context: C_TIME,
    },
    Mechanic {
        id: "watch_time",
        group: "measure",
        title: "Watch time and completion",
        what: "How many seconds of each video you watch, whether you finish it and whether you watch it again.",
        why: "Tells the ranking system exactly which videos hold you, so it can serve more like them.",
        common: false,
        patterns: &[
            "watch time",
            "watchtime*",
            "watched duration",
            "watch duration",
            "watch percent*",
            "percent watched",
            "time watched",
            "watched ms",
            "seconds watched",
            "watched seconds",
            "approx watch time",
            "play time ms",
            "?video completion",
            "?completion rate",
            "?replay count",
            "?watch progress",
            "?view duration {video reel story clip media feed post ad status}",
            "?play duration {video reel story clip media feed post ad status}",
            "?playback duration {video reel story clip media feed post ad status}",
            "?playing time {video reel story clip media feed post ad status}",
        ],
        exclude: &[],
        context: C_WATCH,
    },
    Mechanic {
        id: "impressions",
        group: "measure",
        title: "On-screen (impression) tracking",
        what: "Logs which items appear on your screen, for how long, and how much of each was visible.",
        why: "Even posts you never tap tell the system what caught your eye — how long you paused on them.",
        common: false,
        patterns: &[
            "viewabilit*",
            "vpv",
            "visible duration",
            "visibility track*",
            "?percent visible",
            "?visible percent*",
            "?visible fraction",
            "merlin",
            "view tracking",
            "seen tracking",
            "impression log*",
            "impression track*",
            "?impression*",
            "?viewable",
            "?mark seen",
            "?mark as seen",
            "?p fifty",
            "?p hundred",
            "?item visible",
            "?became visible",
        ],
        exclude: &[],
        context: C_SEEN,
    },
    Mechanic {
        id: "scroll_signals",
        group: "measure",
        title: "Scroll and gesture signals",
        what: "Scroll speed, how far you scroll and how you swipe.",
        why: "How fast you scroll past something — or stop on it — is a strong hint of interest.",
        common: false,
        patterns: &[
            "scroll depth",
            "scroll log*",
            "scroll position log*",
            "scroll velocity log*",
            "?scroll velocity",
            "?scroll speed",
            "?fling velocity",
            "?swipe velocity",
            "?scroll event*",
            "?scroll distance",
        ],
        exclude: &[],
        context: C_SCROLL,
    },
    Mechanic {
        id: "behaviour_log",
        group: "measure",
        title: "Behaviour and navigation logging",
        what: "Analytics events that describe where you go and what you tap, plus explicit engagement metrics.",
        why: "Builds a detailed behavioural profile used to personalise and to optimise designs for engagement.",
        common: true,
        patterns: &[
            "analytics event*",
            "funnel log*",
            "user action log*",
            "interaction log*",
            "engagement*",
            "tap log*",
            "click log*",
            "wam event",
            "nav chain",
            "navigation chain",
            "user activity log*",
            "user activity track*",
            "falco",
            "marauder",
            "honey client",
            "?log event*",
            "?event logger",
            "?event collector",
        ],
        exclude: &[],
        context: C_BEHAVIOUR,
    },
    // ---- pulls you back
    Mechanic {
        id: "notifications",
        group: "return",
        title: "Re-engagement notifications",
        what: "Push or local notifications meant to bring you back, including for people who stopped opening the app.",
        why: "An outside cue — a buzz or a banner — triggers the habit loop.",
        common: true,
        patterns: &[
            "re engagement",
            "reengagement*",
            "re engage*",
            "win back",
            "winback*",
            "notification digest",
            "?push notification*",
            "?local notification*",
            "?schedule notification*",
            "?notification permission*",
            "?dormant*",
            "?lapsed*",
            "?resurrect*",
            "?come back",
            "?comeback*",
            "?nudge*",
        ],
        exclude: &["notification center", "ns notification"],
        context: C_RETURN,
    },
    Mechanic {
        id: "badges",
        group: "return",
        title: "Badges and unread counts",
        what: "Red dots and numbers on the app icon, tabs and buttons.",
        why: "An unfinished-task pull: a number you want to clear.",
        common: true,
        patterns: &[
            "unread count",
            "unseen count",
            "red dot",
            "notification count",
            "activity count",
            "inbox count",
            "new badge",
            "badge count",
            "?badge*",
            "?badged",
            "?unseen*",
            "?unread*",
            "?dot indicator",
        ],
        exclude: &[
            "verified",
            "verification",
            "badge color",
            "badge colour",
            "unreadable",
        ],
        context: C_BADGE,
    },
    Mechanic {
        id: "streaks",
        group: "return",
        title: "Streaks and daily goals",
        what: "Counting consecutive days, or rewarding you for coming back each day.",
        why: "Loss aversion: breaking a streak feels like losing something.",
        common: false,
        patterns: &[
            "streak*",
            "daily goal",
            "days in a row",
            "daily streak",
            "?consecutive day* {streak goal reward login visit open active user}",
        ],
        exclude: &[
            "loss",
            "packet",
            "error",
            "fail",
            "failure",
            "overshoot",
            "retry",
            "crash",
            "transport",
            "sync",
            "toggle",
            "limited",
        ],
        context: &[],
    },
    Mechanic {
        id: "fomo",
        group: "return",
        title: "Disappearing and live content",
        what: "Stories that expire, live broadcasts, and \"seen\" state for content you have not looked at yet.",
        why: "Fear of missing out: if you do not look now, it is gone.",
        common: false,
        patterns: &[
            "story expir*",
            "unseen story",
            "story ring",
            "story tray",
            "live now",
            "vanish mode",
            "?ephemeral*",
            "?expiring",
            "?seen state",
            "?is live",
            "?disappearing*",
            "?last seen",
        ],
        exclude: &[],
        context: C_FOMO,
    },
    Mechanic {
        id: "social",
        group: "return",
        title: "Social feedback",
        what: "Likes, views, reactions and follower counts — signals of other people's approval.",
        why: "Social approval is a powerful, unpredictable reward, so checking for new likes becomes a loop.",
        common: false,
        patterns: &[
            "like count",
            "likes count",
            "reaction count",
            "follower count",
            "followers count",
            "who viewed",
            "liked by",
            "double tap like",
            "likers",
            "seen by",
            "?view count",
            "?viewer count",
        ],
        exclude: &[],
        context: &[],
    },
    // ---- remote
    Mechanic {
        id: "experiments",
        group: "remote",
        title: "A/B experiments and remote switches",
        what: "Settings the company can flip remotely to test variants on groups of users, without an app update.",
        why: "Lets designers measure which variant keeps people engaged longer, and ship the winner.",
        common: true,
        patterns: &[
            "ab test*",
            "ab properties",
            "ab prop*",
            "abprop*",
            "quick experiment*",
            "mobile config*",
            "mobileconfig*",
            "feature flag*",
            "holdout*",
            "remote config*",
            "experiment exposure*",
            "?experiment*",
            "?gatekeeper*",
            "?qe",
        ],
        exclude: &[],
        context: C_EXPERIMENT,
    },
    Mechanic {
        id: "ranking",
        group: "remote",
        title: "Ranking and recommendations",
        what: "Code that orders, scores or picks content for you.",
        why: "The feed is not chronological: it is arranged to maximise the chance that you engage.",
        common: false,
        patterns: &[
            "ranker",
            "rerank*",
            "re rank*",
            "relevance score",
            "engagement score",
            "client ranking",
            "ranking model",
            "ranking score",
            "rank score",
            "?ranking*",
            "?ranked",
            "?rank {score model ml candidate feed signal booster weight}",
            "?recommend*",
            "?suggested*",
            "?for you",
            "?personaliz*",
            "?personalis*",
            "?relevance*",
        ],
        exclude: &[],
        context: C_RANK,
    },
    // ---- reward
    Mechanic {
        id: "haptics",
        group: "reward",
        title: "Haptics and micro-animations",
        what: "Little vibrations and animations when you like, refresh or post.",
        why: "Physical and visual feedback make actions feel satisfying, which reinforces them.",
        common: true,
        patterns: &[
            "haptic*",
            "impact feedback",
            "feedback generator",
            "confetti*",
            "heart animation",
            "like animation",
            "burst animation",
            "?vibrat*",
            "?celebrat*",
            "?sparkle*",
        ],
        exclude: &[],
        context: C_REWARD,
    },
];

/// Where a piece of evidence was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An Objective-C/Swift class (or category).
    Class,
    /// A method of a class (has an address).
    Method,
    /// An instance variable or property.
    Field,
    /// Text stored in the app (event names, keys, UI text).
    String,
    /// A Java/Kotlin class in a `.dex`.
    JavaClass,
    /// A Java/Kotlin method.
    JavaMethod,
    /// A Java/Kotlin field.
    JavaField,
    /// A string literal used by a Java method.
    JavaString,
    /// A library built into the app whose purpose is the mechanic
    /// (an analytics or push-campaign SDK).
    Sdk,
}

impl Kind {
    fn rank(self) -> u8 {
        match self {
            Kind::Sdk => 0,
            Kind::Method | Kind::JavaMethod => 1,
            Kind::JavaString => 2,
            Kind::Field | Kind::JavaField => 3,
            Kind::Class | Kind::JavaClass => 4,
            Kind::String => 5,
        }
    }
}

/// One named thing in the app that matches a mechanic.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Evidence {
    pub kind: Kind,
    pub name: String,
    /// Class that holds the method/field (or the method using a string).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Java method that uses a string literal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Code address (native methods).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<u64>,
    /// Index into [`Report::files`].
    pub file: u32,
    /// Declared type (fields), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
    /// What kind of value the name suggests (`a duration`, `a count`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measures: Option<&'static str>,
    /// Matched pattern.
    pub matched: &'static str,
    /// The owning class's own name is evidence of the same mechanic (its
    /// members are the core of the feature, listed first).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strong: bool,
    /// Matched an ambiguous pattern, accepted because of nearby words.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub weak: bool,
    /// The library it belongs to (only libraries built for engagement —
    /// analytics, push campaigns, experiments — are kept as evidence).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lib: Option<&'static str>,
    /// Instructions in the app's code that use it (calls, reads, writes),
    /// when that was counted. `Some(0)`: declared but never referenced
    /// directly (dead, or only reached dynamically, e.g. by the OS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses: Option<u32>,
}

impl Evidence {
    pub fn new(kind: Kind, name: impl Into<String>, file: u32) -> Self {
        Evidence {
            kind,
            name: name.into(),
            owner: None,
            method: None,
            addr: None,
            file,
            ty: None,
            measures: None,
            matched: "",
            strong: false,
            weak: false,
            lib: None,
            uses: None,
        }
    }
    pub fn owner(mut self, o: impl Into<String>) -> Self {
        self.owner = Some(o.into());
        self
    }
    pub fn addr(mut self, a: u64) -> Self {
        self.addr = Some(a);
        self
    }
    pub fn method(mut self, m: impl Into<String>) -> Self {
        self.method = Some(m.into());
        self
    }
    pub fn ty(mut self, t: Option<String>) -> Self {
        self.ty = t;
        self
    }

    /// How much this item says about its mechanic.
    fn weight(&self) -> u32 {
        if self.matched == MEMBER {
            return 1;
        }
        let base: i32 = match self.kind {
            Kind::Sdk => 6,
            Kind::JavaString => 3,
            Kind::String if sentence_like(&self.name) => 1,
            Kind::String => 2,
            _ => 4,
        };
        (base - i32::from(self.weak) + 2 * i32::from(self.strong)).max(1) as u32
    }
}

/// Log lines, UI sentences and C++ symbols: text, not a name.
fn sentence_like(s: &str) -> bool {
    s.split_whitespace().count() >= 5 || s.contains('%') || s.contains("::") || s.contains("{}")
}

/// Source paths and file names inside text (`../../src/rtc_base/x.cc`).
fn source_path(s: &str) -> bool {
    s.contains("/src/")
        || s.contains("../")
        || [
            ".cc", ".cpp", ".h", ".mm", ".m", ".c", ".swift", ".java", ".kt", ".rs",
        ]
        .iter()
        .any(|e| s.ends_with(e))
}

/// What kind of value a name suggests.
pub fn measures(words: &[String]) -> Option<&'static str> {
    let has = |l: &[&str]| words.iter().any(|w| l.contains(&w.as_str()));
    if has(&[
        "duration",
        "time",
        "ms",
        "millis",
        "seconds",
        "sec",
        "secs",
        "timestamp",
        "interval",
        "elapsed",
        "spent",
        "date",
    ]) {
        Some("a time or duration")
    } else if has(&["count", "counter", "number", "num", "total", "times"]) {
        Some("a count")
    } else if has(&["percent", "percentage", "ratio", "fraction", "rate", "pct"]) {
        Some("a percentage or rate")
    } else if has(&["score", "rank", "ranking", "weight", "relevance"]) {
        Some("a score")
    } else if has(&[
        "enabled", "enable", "disabled", "should", "is", "has", "can", "allow", "allowed",
    ]) {
        Some("an on/off switch")
    } else if has(&[
        "interval",
        "delay",
        "timeout",
        "threshold",
        "limit",
        "max",
        "min",
        "cap",
    ]) {
        Some("a limit")
    } else {
        None
    }
}

struct Pat {
    mech: usize,
    words: Vec<String>,
    /// Last word is a prefix.
    prefix: bool,
    /// Ambiguous: needs a context word.
    weak: bool,
    /// Its own context words (instead of the mechanic's).
    ctx: Option<Vec<String>>,
    text: &'static str,
}

/// A pattern found in a name.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Hit {
    pub mech: usize,
    pub text: &'static str,
    pub weak: bool,
    pat: usize,
    at: usize,
    len: usize,
}

/// Compiled catalogue: patterns indexed by their first word.
pub struct Matcher {
    by_first: HashMap<String, Vec<usize>>,
    /// Patterns whose first (and only) word is a prefix.
    prefix_first: Vec<usize>,
    pats: Vec<Pat>,
    excludes: Vec<Vec<Vec<String>>>,
}

impl Default for Matcher {
    fn default() -> Self {
        Self::new()
    }
}

fn word_is(w: &str, c: &str) -> bool {
    w == c || w.strip_suffix('s') == Some(c) || w.strip_suffix("es") == Some(c)
}

impl Matcher {
    pub fn new() -> Self {
        let mut pats = Vec::new();
        let mut by_first: HashMap<String, Vec<usize>> = HashMap::new();
        let mut prefix_first = Vec::new();
        let mut excludes = Vec::new();
        for (mi, m) in MECHANICS.iter().enumerate() {
            for &p in m.patterns {
                let weak = p.starts_with('?');
                let (body, ctx) = match p.split_once(" {") {
                    Some((b, c)) => (
                        b,
                        Some(
                            c.trim_end_matches('}')
                                .split(' ')
                                .filter(|w| !w.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>(),
                        ),
                    ),
                    None => (p, None),
                };
                let body = body.trim_start_matches('?');
                let prefix = body.ends_with('*');
                let words: Vec<String> = body
                    .trim_end_matches('*')
                    .split(' ')
                    .filter(|w| !w.is_empty())
                    .map(str::to_string)
                    .collect();
                if words.is_empty() {
                    continue;
                }
                let text = body;
                let i = pats.len();
                if prefix && words.len() == 1 {
                    prefix_first.push(i);
                } else {
                    by_first.entry(words[0].clone()).or_default().push(i);
                }
                let squashed = (words.len() > 1).then(|| words.concat());
                pats.push(Pat {
                    mech: mi,
                    words,
                    prefix,
                    weak,
                    ctx: ctx.clone(),
                    text,
                });
                // A multi-word pattern also matches its words run together in
                // one lowercase token (`timespent`, `autoplay`), exactly — or
                // as a prefix when the pattern is one.
                if let Some(sq) = squashed {
                    let j = pats.len();
                    if prefix {
                        prefix_first.push(j);
                    } else {
                        by_first.entry(sq.clone()).or_default().push(j);
                    }
                    pats.push(Pat {
                        mech: mi,
                        words: vec![sq],
                        prefix,
                        weak,
                        ctx,
                        text,
                    });
                }
            }
            excludes.push(
                m.exclude
                    .iter()
                    .map(|e| e.split(' ').map(str::to_string).collect())
                    .collect(),
            );
        }
        Matcher {
            by_first,
            prefix_first,
            pats,
            excludes,
        }
    }

    fn at(&self, p: &Pat, ws: &[String], i: usize) -> bool {
        let n = p.words.len();
        if i + n > ws.len() {
            return false;
        }
        p.words.iter().enumerate().all(|(k, w)| {
            if k == n - 1 && p.prefix {
                ws[i + k].starts_with(w.as_str())
            } else {
                ws[i + k] == *w
            }
        })
    }

    /// Every pattern in `ws`, before context checks (exclusions and
    /// technical words applied).
    fn raw_words(&self, ws: &[String]) -> Vec<Hit> {
        if ws.iter().any(|w| TECH.contains(&w.as_str())) {
            return Vec::new();
        }
        let mut out: Vec<Hit> = Vec::new();
        let mut push = |pi: usize, i: usize| {
            let p = &self.pats[pi];
            let h = Hit {
                mech: p.mech,
                text: p.text,
                weak: p.weak,
                pat: pi,
                at: i,
                len: p.words.len(),
            };
            if !out.contains(&h) {
                out.push(h);
            }
        };
        for (i, w) in ws.iter().enumerate() {
            if let Some(list) = self.by_first.get(w) {
                for &pi in list {
                    let p = &self.pats[pi];
                    if self.at(p, ws, i) {
                        push(pi, i);
                    }
                }
            }
            for &pi in &self.prefix_first {
                let p = &self.pats[pi];
                if w.len() >= p.words[0].len() && w.starts_with(p.words[0].as_str()) {
                    push(pi, i);
                }
            }
        }
        out.retain(|h| {
            !self.excludes[h.mech].iter().any(|ex| {
                ws.windows(ex.len().max(1))
                    .any(|win| win.iter().zip(ex).all(|(a, b)| word_is(a, b)))
            })
        });
        out
    }

    /// The word lists to try for a name: its words, and — when it starts
    /// with a run of capitals — the first word without a 2–3 letter vendor
    /// prefix (`WAABProperties` → `ab properties`, `IGVPVLogger` → `vpv`).
    fn variants(name: &str, ws: &[String]) -> Vec<Vec<String>> {
        let mut v = vec![ws.to_vec()];
        let caps = name.bytes().take_while(u8::is_ascii_uppercase).count();
        if caps >= 4
            && let Some(first) = ws.first()
            && first.len() + 1 >= caps
        {
            for cut in [2, 3] {
                if first.len() > cut + 1 {
                    let mut alt = ws.to_vec();
                    alt[0] = first[cut..].to_string();
                    v.push(alt);
                }
            }
        }
        v
    }

    /// Does a weak hit have a context word (outside the pattern itself) in
    /// the name, or in the surrounding names `ctx`?
    fn has_context(&self, h: &Hit, ws: &[String], ctx: &[String]) -> bool {
        let own = self.pats[h.pat].ctx.as_deref();
        let list = match MECHANICS[h.mech].context {
            [] => CONTENT,
            l => l,
        };
        let ok = |w: &String| match own {
            Some(o) => o.iter().any(|c| word_is(w, c)),
            None => list.iter().any(|c| word_is(w, c)),
        };
        ws.iter()
            .enumerate()
            .any(|(i, w)| (i < h.at || i >= h.at + h.len) && ok(w))
            || ctx.iter().any(ok)
    }

    /// Accepted hits for a name: specific patterns, and ambiguous ones with
    /// context from the name itself, `ctx` (its class, the method using
    /// it), or because `given` mechanics are already established for it
    /// (its class is named for them). One hit per mechanic, specific first.
    pub fn hits(&self, name: &str, ws: &[String], ctx: &[String], given: &[usize]) -> Vec<Hit> {
        let mut out: Vec<Hit> = Vec::new();
        for v in Self::variants(name, ws) {
            for h in self.raw_words(&v) {
                if h.weak && !given.contains(&h.mech) && !self.has_context(&h, &v, ctx) {
                    continue;
                }
                match out.iter_mut().find(|o| o.mech == h.mech) {
                    Some(o) if o.weak && !h.weak => *o = h,
                    Some(_) => {}
                    None => out.push(h),
                }
            }
        }
        out
    }

    /// Mechanics a name *could* be evidence of, before context checks
    /// (a cheap pre-filter for text).
    pub fn matches(&self, name: &str) -> Vec<(usize, &'static str)> {
        if name.len() < 3 || name.len() > 300 {
            return Vec::new();
        }
        let ws = ident_words(name);
        let mut out: Vec<(usize, &'static str)> = Vec::new();
        for v in Self::variants(name, &ws) {
            for h in self.raw_words(&v) {
                if !out.iter().any(|(m, _)| *m == h.mech) {
                    out.push((h.mech, h.text));
                }
            }
        }
        out
    }

    /// Mechanics a name is accepted as evidence of, on its own.
    pub fn accepted(&self, name: &str) -> Vec<usize> {
        if name.len() < 3 || name.len() > 300 {
            return Vec::new();
        }
        let ws = ident_words(name);
        self.hits(name, &ws, &[], &[])
            .into_iter()
            .map(|h| h.mech)
            .collect()
    }
}

/// A mechanic found in the app, with its evidence.
#[derive(Debug, Clone, Serialize)]
pub struct Found {
    #[serde(flatten)]
    pub mechanic: Mechanic,
    /// Name matches kept (evidence below is capped at [`MAX_EVIDENCE`]).
    pub count: usize,
    /// Weight of the evidence (see [`CLEAR`], [`LIKELY`]).
    pub score: u32,
    /// `clear`, `likely` or `weak`.
    pub confidence: &'static str,
    pub evidence: Vec<Evidence>,
    /// Names in the app's own code that only resemble this mechanic (an
    /// ambiguous word without context), with a few examples.
    pub filtered: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub filtered_examples: Vec<String>,
    /// Matches inside libraries that are not about engagement.
    pub ignored: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupOut {
    #[serde(flatten)]
    pub group: Group,
    pub mechanics: Vec<Found>,
}

/// A code file that was read.
#[derive(Debug, Clone, Serialize)]
pub struct FileRef {
    /// Path inside the app (or the file name).
    pub path: String,
    /// `macho`, `dex`, `elf`, …
    pub kind: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Scanned {
    pub classes: usize,
    pub methods: usize,
    pub fields: usize,
    pub strings: usize,
}

/// A library found in the app.
#[derive(Debug, Clone, Serialize)]
pub struct LibOut {
    pub name: &'static str,
    pub purpose: &'static str,
    /// Built for engagement (analytics, campaigns, experiments, ads): its
    /// matches count as evidence.
    pub engagement: bool,
    /// Classes (or whole files) seen from it.
    pub classes: usize,
    /// Its names that matched and were kept as evidence.
    pub counted: usize,
    /// Its look-alike names that were set aside.
    pub ignored: usize,
    /// A few of the set-aside names, with the mechanic they resembled.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<(String, &'static str)>,
}

/// A word that is frequent in the names of the app's own classes.
#[derive(Debug, Clone, Serialize)]
pub struct Topic {
    pub word: String,
    pub classes: u32,
}

/// The overall answer: is this app designed to hold attention?
#[derive(Debug, Clone, Serialize)]
pub struct Verdict {
    /// `high`, `some`, `low` or `none`.
    pub level: &'static str,
    pub title: String,
    pub summary: String,
    /// Supporting facts, one sentence each.
    pub points: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// One-sentence result.
    pub headline: String,
    pub verdict: Verdict,
    /// Mechanics found with clear or likely evidence.
    pub groups: Vec<GroupOut>,
    /// Mechanics with only a little evidence ("weak hints").
    pub weak: Vec<Found>,
    /// Known libraries inside the app.
    pub libraries: Vec<LibOut>,
    /// What the app's own code is about (frequent words in its class names).
    pub topics: Vec<Topic>,
    /// Classes from the app's own code, and from known libraries.
    pub own_classes: usize,
    pub library_classes: usize,
    pub files: Vec<FileRef>,
    pub scanned: Scanned,
    /// What this can and cannot show.
    pub notes: Vec<String>,
}

#[derive(Default)]
struct LibStat {
    classes: usize,
    counted: usize,
    ignored: usize,
    examples: Vec<(String, &'static str)>,
}

/// Facts about a class, cached while its members are added.
struct OwnerInfo {
    key: (u32, String),
    lib: Option<u16>,
    words: Vec<String>,
    mechs: Vec<usize>,
}

/// Accumulates evidence; [`Collector::finish`] builds the report.
pub struct Collector {
    m: Matcher,
    found: Vec<Vec<Evidence>>,
    counts: Vec<usize>,
    filtered: Vec<usize>,
    filtered_examples: Vec<Vec<String>>,
    ignored: Vec<usize>,
    seen: HashSet<(usize, Kind, String, Option<String>)>,
    pub files: Vec<FileRef>,
    pub scanned: Scanned,
    pub notes: Vec<String>,
    app_name: Option<String>,
    file_lib: Vec<Option<u16>>,
    owner: Option<OwnerInfo>,
    libs: HashMap<u16, LibStat>,
    topics: HashMap<String, u32>,
    own_classes: usize,
    library_classes: usize,
    /// Matching member names per file → their library, so the same name
    /// seen again as text (Swift field names) inherits it.
    member_names: HashMap<(u32, String), Option<u16>>,
    /// The app's own classes with their members, for the app map
    /// ([`crate::appmap`]); library classes are left out.
    pub classes: Vec<crate::appmap::ClassIn>,
    /// Android components from the manifest (kind, class, launcher).
    pub components: Vec<crate::appmap::Component>,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

/// Generic words that say nothing about what an app does.
const TOPIC_STOP: &[&str] = &[
    "view",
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
    "previews",
    "body",
    "some",
    "any",
    "shared",
    "common",
    "util",
    "factory",
    "token",
    "record",
    "entry",
    "params",
    "param",
    "settings",
    "setting",
    "options",
    "status",
    "mode",
    "kind",
    "style",
    "row",
    "cells",
    "views",
    "models",
    "controllers",
    "managers",
    "services",
    "objc",
    "class",
    "struct",
    "enum",
    "case",
    "closure",
    "async",
    "sync",
    "operation",
    "handle",
    "async",
    "client",
    "server",
    "message",
    "update",
    "updates",
    "info",
    "error",
    "errors",
    "result",
    "results",
    "con",
    "cons",
    "api",
    "flipped",
    "delegate",
    "func",
];

impl Collector {
    pub fn new() -> Self {
        Collector {
            m: Matcher::new(),
            found: vec![Vec::new(); MECHANICS.len()],
            counts: vec![0; MECHANICS.len()],
            filtered: vec![0; MECHANICS.len()],
            filtered_examples: vec![Vec::new(); MECHANICS.len()],
            ignored: vec![0; MECHANICS.len()],
            seen: HashSet::new(),
            files: Vec::new(),
            scanned: Scanned::default(),
            notes: Vec::new(),
            app_name: None,
            file_lib: Vec::new(),
            owner: None,
            libs: HashMap::new(),
            topics: HashMap::new(),
            own_classes: 0,
            library_classes: 0,
            member_names: HashMap::new(),
            classes: Vec::new(),
            components: Vec::new(),
        }
    }

    /// The library a code file is (a known framework / `.so`), if any.
    pub fn file_library(&self, file: u32) -> Option<u16> {
        self.file_lib(file)
    }

    /// Keep a class for the app map, unless it belongs to a known library.
    pub fn keep_class(&mut self, c: crate::appmap::ClassIn) {
        let lib = self.file_lib(c.file).or_else(|| {
            if c.java {
                libs::by_java(&c.name)
            } else {
                libs::by_class(&c.name)
            }
        });
        if lib.is_none() && self.classes.len() < 400_000 {
            self.classes.push(c);
        }
    }

    /// Build the app map from the classes kept so far.
    pub fn app_map(&self) -> crate::appmap::AppMap {
        let name = self.app_name.clone().unwrap_or_else(|| "This app".into());
        let mut m = crate::appmap::build(
            &self.classes,
            &|f| self.file_lib(f),
            &self.components,
            &name,
        );
        // Library classes were not kept: take their count from the scan.
        m.library_classes = self.library_classes;
        let mut libsv: Vec<(String, String, usize)> = self
            .libs
            .iter()
            .filter(|(_, st)| st.classes > 0)
            .map(|(l, st)| {
                (
                    libs::get(*l).name.to_string(),
                    libs::get(*l).purpose.to_string(),
                    st.classes,
                )
            })
            .collect();
        libsv.sort_by_key(|l| std::cmp::Reverse(l.2));
        if !libsv.is_empty() {
            m.libraries = libsv;
        }
        crate::appmap::tell(&mut m, &name);
        m
    }

    /// The app's display name (used in the verdict).
    pub fn set_app_name(&mut self, name: impl Into<String>) {
        let n = name.into();
        if !n.is_empty() {
            self.app_name = Some(n);
        }
    }

    pub fn matcher(&self) -> &Matcher {
        &self.m
    }

    /// Register a file; returns its index for [`Evidence::file`]. A file
    /// that is a known library (`WebRTC.framework`) puts everything in it
    /// under that library.
    pub fn file(&mut self, f: FileRef) -> u32 {
        let lib = libs::by_file(&f.path);
        if let Some(l) = lib {
            self.libs.entry(l).or_default();
        }
        self.file_lib.push(lib);
        self.files.push(f);
        (self.files.len() - 1) as u32
    }

    fn file_lib(&self, file: u32) -> Option<u16> {
        self.file_lib.get(file as usize).copied().flatten()
    }

    /// Library of a class name in `file` (`None`: the app's own code).
    fn class_lib(&self, kind: Kind, class: &str, file: u32) -> Option<u16> {
        self.file_lib(file).or_else(|| match kind {
            Kind::JavaClass | Kind::JavaMethod | Kind::JavaField | Kind::JavaString => {
                libs::by_java(class)
            }
            _ => libs::by_class(class),
        })
    }

    /// The short name of a class, for matching: Java package and Swift
    /// module dropped (`com.x.feed.ReelsViewer` → `ReelsViewer`).
    fn short(kind: Kind, class: &str) -> &str {
        match kind {
            Kind::JavaClass | Kind::JavaMethod | Kind::JavaField | Kind::JavaString => {
                let s = class.rsplit('.').next().unwrap_or(class);
                s.rsplit('$').next().unwrap_or(s)
            }
            _ => class,
        }
    }

    /// Mechanics a class's name establishes for its members (gated by
    /// where the class comes from).
    fn owner_mechs(&self, kind: Kind, class: &str, lib: Option<u16>) -> Vec<usize> {
        let mut v = self.m.accepted(Self::short(kind, class));
        if let Some(l) = lib {
            let cf = libs::get(l).counts_for;
            v.retain(|&mi| cf.contains(&MECHANICS[mi].group));
        }
        v.sort_unstable();
        v.dedup();
        v
    }

    fn owner_info(&mut self, kind: Kind, class: &str, file: u32) -> &OwnerInfo {
        let fresh = self
            .owner
            .as_ref()
            .is_none_or(|o| o.key.0 != file || o.key.1 != class);
        if fresh {
            let lib = self.class_lib(kind, class, file);
            // Context words: the class's name (with its package for Java:
            // `com.x.feed.Player` is about a feed).
            let words = ident_words(class);
            let mechs = self.owner_mechs(kind, class, lib);
            self.owner = Some(OwnerInfo {
                key: (file, class.to_string()),
                lib,
                words,
                mechs,
            });
        }
        // Just set when it was empty or stale.
        self.owner.as_ref().unwrap_or_else(|| unreachable!())
    }

    /// Mechanics a class (or category) name matches: its members are the
    /// code of that mechanic, whatever their own names. `name` is the full
    /// class name (Swift module / Java package included).
    pub fn class_mechanics(&mut self, kind: Kind, name: &str, file: u32) -> Vec<usize> {
        if name.is_empty() || name.len() > 300 {
            return Vec::new();
        }
        self.owner_info(kind, name, file).mechs.clone()
    }

    /// Add a member of a class whose name matched `class_mechs`: evidence
    /// for those mechanics (strong) even when its own name says nothing.
    pub fn add_member(&mut self, ev: Evidence, class_mechs: &[usize]) -> bool {
        let mut any = self.add(ev.clone());
        if class_mechs.is_empty() || ev.name.is_empty() || ev.name.len() > 300 {
            return any;
        }
        let lib = ev
            .owner
            .as_deref()
            .and_then(|o| self.class_lib(ev.kind, o, ev.file));
        let ws = ident_words(&ev.name);
        let meas = measures(&ws);
        for &mi in class_mechs {
            let key = (mi, ev.kind, ev.name.clone(), ev.owner.clone());
            if !self.seen.insert(key) {
                continue;
            }
            // Not counted in `counts` ("places" are name matches).
            any = true;
            let slot = if self.found[mi].len() < MAX_EVIDENCE * 4 {
                Some(self.found[mi].len())
            } else {
                self.found[mi].iter().rposition(|e| !e.strong)
            };
            if let Some(i) = slot {
                let mut e = ev.clone();
                e.matched = MEMBER;
                e.measures = meas;
                e.strong = true;
                e.lib = lib.map(|l| libs::get(l).name);
                if i == self.found[mi].len() {
                    self.found[mi].push(e);
                } else {
                    self.found[mi][i] = e;
                }
            }
        }
        any
    }

    fn tally_topics(&mut self, kind: Kind, name: &str) {
        if name.contains("SWIFTPM_MODULE_BUNDLER") || name.contains("::") || name.contains('<') {
            return;
        }
        let short = match kind {
            Kind::JavaClass => Self::short(kind, name),
            // Swift: drop the module (`Macky.ConnectionManager`).
            _ => name.split_once('.').map(|(_, r)| r).unwrap_or(name),
        };
        let short = short.split('(').next().unwrap_or(short);
        let mut seen: Vec<String> = Vec::new();
        for w in ident_words(short) {
            if w.len() < 3 || w.bytes().any(|b| b.is_ascii_digit()) {
                continue;
            }
            let singular = w
                .strip_suffix('s')
                .filter(|s| {
                    s.len() > 2 && !s.ends_with('s') && !s.ends_with('u') && !s.ends_with('i')
                })
                .map(str::to_string);
            let w = singular.unwrap_or(w);
            if TOPIC_STOP.contains(&w.as_str()) || seen.contains(&w) {
                continue;
            }
            seen.push(w);
        }
        if self.topics.len() > 50_000 {
            return;
        }
        for w in seen {
            *self.topics.entry(w).or_default() += 1;
        }
    }

    /// Match `ev.name` and keep it under every mechanic it is evidence of.
    /// Returns whether it matched anything (including look-alikes that
    /// were set aside).
    pub fn add(&mut self, ev: Evidence) -> bool {
        if ev.name.is_empty() || ev.name.len() > 300 {
            return false;
        }
        // Where it comes from, and its class's context.
        let (lib, ctx, given): (Option<u16>, Vec<String>, Vec<usize>) = match ev.kind {
            Kind::Class | Kind::JavaClass => {
                let lib = self.class_lib(ev.kind, &ev.name, ev.file);
                match lib {
                    Some(l) => {
                        self.libs.entry(l).or_default().classes += 1;
                        self.library_classes += 1;
                    }
                    None => {
                        self.own_classes += 1;
                        self.tally_topics(ev.kind, &ev.name);
                    }
                }
                // A Java class's package is its context.
                let ctx = if ev.kind == Kind::JavaClass {
                    ident_words(&ev.name)
                } else {
                    Vec::new()
                };
                (lib, ctx, Vec::new())
            }
            Kind::String => {
                if source_path(&ev.name) {
                    return false;
                }
                let lib = self.file_lib(ev.file).or_else(|| {
                    self.member_names
                        .get(&(ev.file, ev.name.clone()))
                        .copied()
                        .flatten()
                        .or_else(|| libs::by_text(&ev.name))
                });
                (lib, Vec::new(), Vec::new())
            }
            Kind::Sdk => (None, Vec::new(), Vec::new()),
            _ => match ev.owner.clone() {
                Some(o) => {
                    let info = self.owner_info(ev.kind, &o, ev.file);
                    let mut ctx = info.words.clone();
                    let (lib, given) = (info.lib, info.mechs.clone());
                    if let Some(m) = &ev.method {
                        ctx.extend(ident_words(m));
                    }
                    (lib, ctx, given)
                }
                None => (self.file_lib(ev.file), Vec::new(), Vec::new()),
            },
        };
        let short = match ev.kind {
            Kind::JavaClass => Self::short(ev.kind, &ev.name).to_string(),
            _ => ev.name.clone(),
        };
        let ws = ident_words(&short);
        if ws.is_empty() {
            return false;
        }
        let raw = self.m.matches(&short);
        if raw.is_empty() {
            return false;
        }
        if matches!(
            ev.kind,
            Kind::Method | Kind::Field | Kind::JavaMethod | Kind::JavaField
        ) {
            self.member_names.insert((ev.file, ev.name.clone()), lib);
        }
        let hits = self.m.hits(&short, &ws, &ctx, &given);
        // Look-alikes: in the app's own code, an ambiguous word without
        // context (kept as a count and a few examples, for transparency).
        if lib.is_none() {
            for (mi, _) in &raw {
                if !hits.iter().any(|h| h.mech == *mi) {
                    self.filtered[*mi] += 1;
                    let ex = &mut self.filtered_examples[*mi];
                    if ex.len() < 6 && !ex.contains(&ev.name) {
                        ex.push(ev.name.clone());
                    }
                }
            }
        }
        let meas = measures(&ws);
        for h in hits {
            let mi = h.mech;
            let group = MECHANICS[mi].group;
            if let Some(l) = lib
                && !libs::get(l).counts_for.contains(&group)
            {
                // A library that is not about engagement: set aside.
                let key = (mi, ev.kind, ev.name.clone(), ev.owner.clone());
                if self.seen.insert(key) {
                    self.ignored[mi] += 1;
                    let st = self.libs.entry(l).or_default();
                    st.ignored += 1;
                    if st.examples.len() < 6 && !st.examples.iter().any(|(n, _)| *n == ev.name) {
                        st.examples.push((ev.name.clone(), MECHANICS[mi].title));
                    }
                }
                continue;
            }
            let key = (mi, ev.kind, ev.name.clone(), ev.owner.clone());
            if !self.seen.insert(key) {
                continue;
            }
            self.counts[mi] += 1;
            if let Some(l) = lib {
                self.libs.entry(l).or_default().counted += 1;
            }
            let strong = given.contains(&mi);
            let slot = if self.found[mi].len() < MAX_EVIDENCE * 4 {
                Some(self.found[mi].len())
            } else if strong {
                // Full: a core-class member displaces a stray match.
                self.found[mi].iter().rposition(|e| !e.strong)
            } else {
                None
            };
            if let Some(i) = slot {
                let mut e = ev.clone();
                e.matched = h.text;
                e.measures = meas;
                e.strong = strong;
                e.weak = h.weak && !strong;
                e.lib = lib.map(|l| libs::get(l).name);
                if i == self.found[mi].len() {
                    self.found[mi].push(e);
                } else {
                    self.found[mi][i] = e;
                }
            }
        }
        true
    }

    /// The evidence kept so far from file `file` (to attach use counts).
    pub fn evidence_mut(&mut self, file: u32) -> impl Iterator<Item = &mut Evidence> {
        self.found
            .iter_mut()
            .flatten()
            .filter(move |e| e.file == file)
    }

    /// Score of a mechanic's evidence: summed weights, at most
    /// [`OWNER_CAP`] per class (one big class cannot make a mechanic).
    fn score(ev: &[Evidence]) -> u32 {
        let mut per: HashMap<&str, u32> = HashMap::new();
        for e in ev {
            let k = e.owner.as_deref().unwrap_or(&e.name);
            let s = per.entry(k).or_default();
            *s = (*s + e.weight()).min(OWNER_CAP);
        }
        per.values().sum()
    }

    pub fn finish(mut self) -> Report {
        // A built-in engagement library is itself evidence.
        let mut present: Vec<u16> = self.libs.keys().copied().collect();
        present.sort_unstable();
        for &l in &present {
            let lib = libs::get(l);
            if let Some(mid) = lib.adds
                && let Some(mi) = MECHANICS.iter().position(|m| m.id == mid)
            {
                let mut e = Evidence::new(Kind::Sdk, lib.name, 0);
                e.matched = "built-in library";
                e.lib = Some(lib.name);
                self.found[mi].insert(0, e);
                self.counts[mi] += 1;
            }
        }

        let mut groups = Vec::new();
        let mut weak = Vec::new();
        let mut all: Vec<(usize, &'static str, u32)> = Vec::new();
        for g in GROUPS {
            let mut mechs = Vec::new();
            for (mi, m) in MECHANICS.iter().enumerate() {
                if m.group != g.id || self.counts[mi] == 0 {
                    continue;
                }
                let mut ev = std::mem::take(&mut self.found[mi]);
                let score = Self::score(&ev);
                let confidence = if score >= CLEAR {
                    "clear"
                } else if score >= LIKELY {
                    "likely"
                } else {
                    "weak"
                };
                sort_evidence(&mut ev);
                ev.truncate(if confidence == "weak" {
                    40
                } else {
                    MAX_EVIDENCE
                });
                all.push((mi, confidence, score));
                let f = Found {
                    mechanic: *m,
                    count: self.counts[mi],
                    score,
                    confidence,
                    evidence: ev,
                    filtered: self.filtered[mi],
                    filtered_examples: std::mem::take(&mut self.filtered_examples[mi]),
                    ignored: self.ignored[mi],
                };
                if confidence == "weak" {
                    weak.push(f);
                } else {
                    mechs.push(f);
                }
            }
            mechs.sort_by_key(|m| std::cmp::Reverse(m.score));
            if !mechs.is_empty() {
                groups.push(GroupOut {
                    group: *g,
                    mechanics: mechs,
                });
            }
        }
        weak.sort_by_key(|m| std::cmp::Reverse(m.score));

        let mut libraries: Vec<LibOut> = present
            .iter()
            .map(|&l| {
                let lib = libs::get(l);
                let st = self.libs.remove(&l).unwrap_or_default();
                LibOut {
                    name: lib.name,
                    purpose: lib.purpose,
                    engagement: !lib.counts_for.is_empty(),
                    classes: st.classes,
                    counted: st.counted,
                    ignored: st.ignored,
                    examples: st.examples,
                }
            })
            .collect();
        libraries.sort_by(|a, b| {
            b.engagement
                .cmp(&a.engagement)
                .then((b.ignored + b.classes).cmp(&(a.ignored + a.classes)))
                .then(a.name.cmp(b.name))
        });

        let mut topics: Vec<Topic> = self
            .topics
            .into_iter()
            .filter(|(_, n)| *n >= 2)
            .map(|(word, classes)| Topic { word, classes })
            .collect();
        topics.sort_by(|a, b| b.classes.cmp(&a.classes).then(a.word.cmp(&b.word)));
        topics.truncate(14);

        let verdict = verdict(
            self.app_name.as_deref(),
            &all,
            &libraries,
            &topics,
            self.filtered.iter().sum(),
            self.own_classes,
            self.library_classes,
        );
        let headline = format!("{} {}", verdict.title, verdict.summary);

        let mut notes = vec![
            "The ranking algorithm itself runs on the company's servers. An app only contains the client side: what it shows, how it nudges, and what it measures and sends back.".to_string(),
            "Evidence is found by name: it shows code with that purpose exists, not that it is switched on for you (many features sit behind remote experiments).".to_string(),
            "Ambiguous words (\"suggested\", \"recommended\", \"prefetch\", \"experiment\", \"last seen\"…) only count next to content words (post, video, feed, user…), and names inside libraries built for other purposes (video calls, updates, sign-in) are set aside.".to_string(),
        ];
        notes.extend(self.notes);
        Report {
            headline,
            verdict,
            groups,
            weak,
            libraries,
            topics,
            own_classes: self.own_classes,
            library_classes: self.library_classes,
            files: self.files,
            scanned: self.scanned,
            notes,
        }
    }
}

/// Core classes' members first, grouped by class (the classes whose members
/// the code really uses most first); then by use, explainable methods first,
/// specific (short) names.
fn sort_evidence(ev: &mut [Evidence]) {
    let score = |e: &Evidence| -> i64 {
        let used = match e.uses {
            Some(0) => 0,
            Some(n) => 3 + i64::from(n.min(60)) / 10,
            None => 1,
        };
        // Its own name names the mechanic, or says what it holds.
        let named = if e.matched == MEMBER {
            0
        } else if e.weak {
            1
        } else {
            2
        };
        used + named + i64::from(e.measures.is_some()) + if e.kind == Kind::Sdk { 10 } else { 0 }
    };
    let mut owner_score: HashMap<String, i64> = HashMap::new();
    for e in ev.iter().filter(|e| e.strong) {
        *owner_score
            .entry(e.owner.clone().unwrap_or_default())
            .or_default() += score(e);
    }
    let os = |e: &Evidence| {
        owner_score
            .get(e.owner.as_deref().unwrap_or(""))
            .copied()
            .unwrap_or(0)
    };
    ev.sort_by(|a, b| {
        (b.kind == Kind::Sdk)
            .cmp(&(a.kind == Kind::Sdk))
            .then(b.strong.cmp(&a.strong))
            .then_with(|| {
                if a.strong && b.strong {
                    os(b).cmp(&os(a)).then_with(|| a.owner.cmp(&b.owner))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| score(b).cmp(&score(a)))
            .then(a.kind.rank().cmp(&b.kind.rank()))
            .then(a.name.len().cmp(&b.name.len()))
            .then(a.name.cmp(&b.name))
    });
}

fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [a] => a.clone(),
        [a, b] => format!("{a} and {b}"),
        [rest @ .., last] => format!("{}, and {last}", rest.join(", ")),
    }
}

/// The overall verdict from the mechanics' confidences.
fn verdict(
    app: Option<&str>,
    all: &[(usize, &'static str, u32)],
    libraries: &[LibOut],
    topics: &[Topic],
    filtered: usize,
    own: usize,
    lib_classes: usize,
) -> Verdict {
    let app = app.unwrap_or("This app");
    let title_of = |mi: usize| MECHANICS[mi].title.to_lowercase();
    let pick = |conf: &str, common: bool| -> Vec<usize> {
        all.iter()
            .filter(|(mi, c, _)| *c == conf && MECHANICS[*mi].common == common)
            .map(|(mi, _, _)| *mi)
            .collect()
    };
    let core_clear = pick("clear", false);
    let core_likely = pick("likely", false);
    let common: Vec<usize> = all
        .iter()
        .filter(|(mi, c, _)| *c != "weak" && MECHANICS[*mi].common)
        .map(|(mi, _, _)| *mi)
        .collect();
    let group_of = |mi: &usize| MECHANICS[*mi].group;
    let keeps = core_clear.iter().any(|m| group_of(m) == "scroll");
    let measures = core_clear.iter().any(|m| group_of(m) == "measure");
    let core: Vec<usize> = core_clear.iter().chain(&core_likely).copied().collect();
    let names = |v: &[usize]| join_and(&v.iter().map(|&m| title_of(m)).collect::<Vec<_>>());

    let (level, title, summary) = if core_clear.len() >= 4 && keeps && measures {
        (
            "high",
            "Many engagement mechanics built in.".to_string(),
            format!(
                "{app}'s code has {} engagement mechanics with clear evidence: {}.",
                core_clear.len(),
                names(&core_clear)
            ),
        )
    } else if core_clear.len() >= 2 || core.len() >= 3 {
        (
            "some",
            "Some engagement design.".to_string(),
            format!("{app}'s code has {}.", names(&core)),
        )
    } else if !core.is_empty() {
        (
            "low",
            "Little sign of engagement design.".to_string(),
            format!(
                "Only {} {} found in {app}'s code; on its own that is not a sign of an app built to hold attention.",
                names(&core),
                if core.len() == 1 { "was" } else { "were" }
            ),
        )
    } else {
        (
            "none",
            "No sign of engagement design.".to_string(),
            format!(
                "{app}'s code has no endless feed, autoplay, attention measurement, ranking or streaks."
            ),
        )
    };

    let mut points = Vec::new();
    if !topics.is_empty() {
        let t: Vec<String> = topics.iter().take(8).map(|t| t.word.clone()).collect();
        points.push(format!("Its own code is mostly about: {}.", t.join(", ")));
    }
    if !common.is_empty() {
        points.push(format!(
            "Also present, as in most apps: {}. These are common features and do not by themselves make an app attention-seeking.",
            names(&common)
        ));
    }
    let eng: Vec<String> = libraries
        .iter()
        .filter(|l| l.engagement)
        .map(|l| format!("{} ({})", l.name, l.purpose))
        .collect();
    if !eng.is_empty() {
        points.push(format!(
            "Built-in engagement libraries: {}.",
            join_and(&eng)
        ));
    }
    let set_aside: Vec<&LibOut> = libraries
        .iter()
        .filter(|l| !l.engagement && l.ignored > 0)
        .collect();
    if !set_aside.is_empty() {
        let n: usize = set_aside.iter().map(|l| l.ignored).sum();
        let list: Vec<String> = set_aside
            .iter()
            .take(5)
            .map(|l| format!("{} — {}", l.name, l.purpose))
            .collect();
        points.push(format!(
            "{n} look-alike name{} set aside because {} inside libraries used for other things: {}.",
            if n == 1 { " was" } else { "s were" },
            if n == 1 { "it is" } else { "they are" },
            join_and(&list)
        ));
    }
    if filtered > 0 {
        points.push(format!(
            "{filtered} name{} in its own code only resemble{} a mechanic (an ambiguous word such as \"suggested\" or \"preload\" with nothing about content nearby) and {} not counted.",
            if filtered == 1 { "" } else { "s" },
            if filtered == 1 { "s" } else { "" },
            if filtered == 1 { "was" } else { "were" },
        ));
    }
    if own + lib_classes > 0 && lib_classes > 0 {
        points.push(format!(
            "{} of {} classes are the app's own; the rest come from {} known librar{}.",
            own,
            own + lib_classes,
            libraries.len(),
            if libraries.len() == 1 { "y" } else { "ies" }
        ));
    }
    Verdict {
        level,
        title,
        summary,
        points,
    }
}

/// Pull printable-text runs worth matching out of raw bytes (C strings in
/// a binary's text sections, a `.so` file's rodata, …): 5–160 characters,
/// mostly identifier-like or short sentences.
pub fn text_runs(b: &[u8], mut f: impl FnMut(&str)) {
    let mut start = None;
    for (i, &c) in b.iter().enumerate() {
        let ok = (0x20..0x7f).contains(&c);
        match (ok, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                let len = i - s;
                if (5..=160).contains(&len)
                    && let Ok(t) = std::str::from_utf8(&b[s..i])
                    && t.bytes().filter(u8::is_ascii_alphabetic).count() * 2 >= len
                {
                    f(t);
                }
                start = None;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mech(name: &str) -> Vec<&'static str> {
        Matcher::new()
            .accepted(name)
            .into_iter()
            .map(|i| MECHANICS[i].id)
            .collect()
    }

    #[test]
    fn recognises_names() {
        assert!(mech("WATimeSpentMonitor").contains(&"time_spent"));
        assert!(mech("timespentMonitorPreferences").contains(&"time_spent"));
        assert!(mech("channels_video_autoplay").contains(&"autoplay"));
        assert!(
            mech("logGlobalSERPBusinessSectionImpressionWithAbProperties:")
                .contains(&"impressions")
        );
        assert!(mech("FBMerlinManager").contains(&"impressions"));
        assert!(mech("_approx_watch_time").contains(&"watch_time"));
        assert!(mech("ig_android_feed_prefetch_next_video").contains(&"prefetch"));
        assert!(mech("WAABProperties").contains(&"experiments"));
        assert!(mech("pFiftyItem").contains(&"impressions"));
        assert!(!mech("unreadMessageBadgeColor").contains(&"badges"));
        assert!(mech("NSNotificationCenter").is_empty());
        assert!(mech("meta_verified_badge_visible").is_empty());
        assert!(mech("catalog").is_empty());
    }

    /// Words that only look like engagement mechanics (all seen in a
    /// remote-control app, which has none).
    #[test]
    fn look_alikes_do_not_count() {
        for n in [
            "suggestedTimeOutDate",
            "suggestedTimeout",
            "ecdsa-with-Recommended",
            ", recommended_probe_size = ",
            "WebRTC.Audio.Apm.RecommendedInputVolume.OnChangeToMatchTarget",
            "nearend_tuning_max_inc_factor",
            "deltaFromSparkleLocales",
            "lastSeen",
            "prefersEphemeralSession",
            "maybeRemoveTempFilesAtURL:expiringTime:",
            "Complete your purchase and come back here.",
            "Enabled BweLossExperiment with parameters ",
            "updateDockBadge",
            "supportQueueLoadMore:",
            "resetViewportDimension",
            "autoScrollDelta",
            "session_duration",
            "Currently available for you",
            "The desired maximum percentage of time spent in old gen GC",
            "requestVideo:completion:",
            "WAIncomingCallVibrator",
            "Impression",
        ] {
            assert!(mech(n).is_empty(), "{n} matched {:?}", mech(n));
        }
    }

    #[test]
    fn ambiguous_words_count_with_content() {
        assert!(mech("suggestedAccountsForYou").contains(&"ranking"));
        assert!(mech("rankFeedItems").contains(&"ranking"));
        assert!(mech("updateLoadMoreBtnVisibility").is_empty());
        assert!(mech("rankFeed").contains(&"ranking"));
        assert!(mech("channelParticipantRank").is_empty());
        assert!(mech("visiblePercentageData").is_empty());
        // WhatsApp's analytics event (behaviour logging), not watch time.
        assert!(!mech("WamEventCall.pinning_view_duration").contains(&"watch_time"));
        assert!(mech("reel_view_duration").contains(&"watch_time"));
        assert!(mech("syncToDeviceToggleStreak").is_empty());
        assert!(mech("consecutiveDayShowingBanner").is_empty());
        assert!(mech("is_live_activity_state_set").is_empty());
        assert!(mech("suggestedShortName").is_empty());
        assert!(
            mech("dev.flutter.pigeon.shared_preferences_foundation.UserDefaultsApi.set").is_empty()
        );
        assert!(mech("recommendedReels").contains(&"ranking"));
        assert!(mech("loadMoreFeedItems").contains(&"endless_feed"));
        assert!(mech("prefetchNextVideo").contains(&"prefetch"));
        assert!(mech("fullImpressionTime").contains(&"impressions"));
        assert!(mech("unseenStoryCount").contains(&"fomo"));
        assert!(mech("storyExpiresAt").contains(&"fomo"));
    }

    #[test]
    fn libraries_are_set_aside_and_engagement_sdks_count() {
        let mut c = Collector::new();
        c.set_app_name("Remote");
        let app = c.file(FileRef {
            path: "Contents/MacOS/Remote".into(),
            kind: "macho".into(),
            size: 1,
            note: None,
        });
        let rtc = c.file(FileRef {
            path: "Contents/Frameworks/WebRTC.framework".into(),
            kind: "macho".into(),
            size: 1,
            note: None,
        });
        // A video-ranking string inside WebRTC is still WebRTC's.
        c.add(Evidence::new(
            Kind::String,
            "rank_video_candidates_by_score",
            rtc,
        ));
        c.add(Evidence::new(Kind::Class, "Remote.ConnectionManager", app));
        c.add(Evidence::new(Kind::Class, "Remote.DeviceList", app));
        c.add(Evidence::new(Kind::Class, "Remote.DeviceRow", app));
        c.add(Evidence::new(Kind::Class, "Remote.ConnectionLog", app));
        // An analytics SDK statically linked in: its events count.
        c.add(Evidence::new(Kind::Class, "FIRAnalytics", app));
        c.add(Evidence::new(Kind::Class, "FIRAnalyticsConfiguration", app));
        let r = c.finish();
        assert!(
            r.groups
                .iter()
                .all(|g| g.mechanics.iter().all(|m| m.mechanic.id != "ranking"))
        );
        let webrtc = r
            .libraries
            .iter()
            .find(|l| l.name == "WebRTC")
            .expect("webrtc");
        assert_eq!(webrtc.ignored, 1);
        assert!(
            r.libraries
                .iter()
                .any(|l| l.name == "Firebase Analytics" && l.engagement)
        );
        let bl = r
            .groups
            .iter()
            .flat_map(|g| &g.mechanics)
            .find(|m| m.mechanic.id == "behaviour_log")
            .expect("analytics SDK is behaviour logging");
        assert_eq!(bl.evidence[0].kind, Kind::Sdk);
        assert_eq!(r.verdict.level, "none");
        assert!(r.topics.iter().any(|t| t.word == "connection"));
        assert!(r.topics.iter().any(|t| t.word == "device"));
    }

    #[test]
    fn collects_and_reports() {
        let mut c = Collector::new();
        let f = c.file(FileRef {
            path: "App".into(),
            kind: "macho".into(),
            size: 1,
            note: None,
        });
        assert!(
            !c.add(
                Evidence::new(Kind::Method, "applicationDidSendEvent", f)
                    .owner("WATimeSpentMonitor")
                    .addr(0x10)
            )
        );
        // An ambiguous name counts in a class named for the mechanic.
        assert!(
            c.add(Evidence::new(Kind::Field, "_lastActivityTime", f).owner("WATimeSpentMonitor"))
        );
        assert!(c.add(Evidence::new(Kind::Class, "WATimeSpentMonitor", f)));
        // duplicates are not counted twice
        assert!(c.add(Evidence::new(Kind::Class, "WATimeSpentMonitor", f)));
        let r = c.finish();
        let t = r
            .groups
            .iter()
            .flat_map(|g| &g.mechanics)
            .chain(&r.weak)
            .find(|m| m.mechanic.id == "time_spent")
            .expect("mech");
        assert_eq!(t.count, 2);
        assert_eq!(t.evidence[0].kind, Kind::Field);
        assert!(t.evidence[0].strong);
        assert_eq!(t.evidence[0].measures, Some("a time or duration"));
    }

    #[test]
    fn runs() {
        let mut v = Vec::new();
        text_runs(
            b"\0\x01ig_feed_time_spent\0ab\0You're all caught up\0\xff\xfe",
            |s| v.push(s.to_string()),
        );
        assert_eq!(v, ["ig_feed_time_spent", "You're all caught up"]);
    }
}

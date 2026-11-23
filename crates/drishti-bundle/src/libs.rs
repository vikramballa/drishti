//! Which code in an app is the app's own, and which comes from a known
//! library. The attention map needs this: a word like "experiment",
//! "recommended" or "sparkle" inside WebRTC, the Sparkle updater or
//! Firebase sign-in says nothing about how the app treats its users.
//!
//! A library is recognised by the file it lives in (`WebRTC.framework`,
//! `libjingle_peerconnection_so.so`), by a Swift module (`FirebaseAuth.X`),
//! by an Objective-C class prefix (`GULSwizzler`), by a Java package
//! (`org.webrtc.`), or — for text — by a marker inside the text. Anything
//! not recognised is treated as the app's own code.
//!
//! Some libraries exist *for* engagement — analytics, attribution, push
//! campaigns, remote experiments — and what they contain does count, for the
//! mechanic groups listed in [`Lib::counts_for`].

/// A known library.
#[derive(Debug, Clone, Copy)]
pub struct Lib {
    pub name: &'static str,
    /// What it is for, in plain words.
    pub purpose: &'static str,
    /// Attention-map groups (`measure`, `return`, `remote`) its names count
    /// for. Empty: not about engagement — its look-alike names are ignored.
    pub counts_for: &'static [&'static str],
    /// Mechanic that having this library is itself evidence of.
    pub adds: Option<&'static str>,
    /// Lowercase prefixes of a framework / dylib / `.so` file stem (`lib`
    /// stripped).
    pub files: &'static [&'static str],
    /// Swift module names (exact).
    pub modules: &'static [&'static str],
    /// Objective-C class prefixes. One ending in a capital (`FIR`) must be
    /// followed by a capital; a whole word (`Sentry`) by a non-lowercase;
    /// one ending in `$` is an exact class name.
    pub objc: &'static [&'static str],
    /// Java package prefixes (with the trailing dot).
    pub java: &'static [&'static str],
    /// Text containing one of these belongs to the library.
    pub marks: &'static [&'static str],
}

const fn lib(name: &'static str, purpose: &'static str) -> Lib {
    Lib {
        name,
        purpose,
        counts_for: &[],
        adds: None,
        files: &[],
        modules: &[],
        objc: &[],
        java: &[],
        marks: &[],
    }
}

const ANALYTICS: &[&str] = &["measure", "remote"];
const PUSH: &[&str] = &["return", "measure"];
const EXPERIMENTS: &[&str] = &["remote"];
const ADS: &[&str] = &["measure"];

/// The catalogue. More specific entries come first (Firebase Analytics
/// before Firebase).
pub const LIBS: &[Lib] = &[
    // ---- engagement: analytics, attribution, campaigns, experiments
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        files: &["firebaseanalytics", "googleappmeasurement"],
        modules: &["FirebaseAnalytics", "GoogleAppMeasurement"],
        // Exact: FirebaseCore's `FIRAnalyticsConfiguration` ships without it.
        objc: &["FIRAnalytics$", "APM"],
        java: &[
            "com.google.firebase.analytics.",
            "com.google.android.gms.measurement.",
        ],
        ..lib(
            "Firebase Analytics",
            "Google's app analytics: records screens, events and sessions",
        )
    },
    Lib {
        counts_for: EXPERIMENTS,
        adds: Some("experiments"),
        modules: &["FirebaseRemoteConfig", "FirebaseABTesting"],
        objc: &["FIRRemoteConfig", "FIRExperiment", "FIRAB"],
        java: &[
            "com.google.firebase.remoteconfig.",
            "com.google.firebase.abt.",
        ],
        files: &["firebaseremoteconfig", "firebaseabtesting"],
        ..lib(
            "Firebase Remote Config",
            "settings and A/B tests changed from Google's servers",
        )
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        modules: &["FirebaseInAppMessaging"],
        objc: &["FIRIAM", "FIRInAppMessaging"],
        java: &["com.google.firebase.inappmessaging."],
        files: &["firebaseinappmessaging"],
        ..lib(
            "Firebase In-App Messaging",
            "marketing messages shown inside the app",
        )
    },
    Lib {
        counts_for: PUSH,
        modules: &["FirebaseMessaging"],
        objc: &["FIRMessaging"],
        java: &["com.google.firebase.messaging."],
        files: &["firebasemessaging"],
        ..lib("Firebase Cloud Messaging", "push notifications")
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &["Amplitude", "AmplitudeSwift"],
        objc: &["Amplitude"],
        java: &["com.amplitude."],
        files: &["amplitude"],
        marks: &["Amplitude"],
        ..lib(
            "Amplitude",
            "product analytics: records what you tap and where you go",
        )
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &["Mixpanel"],
        objc: &["Mixpanel"],
        java: &["com.mixpanel."],
        files: &["mixpanel"],
        ..lib(
            "Mixpanel",
            "product analytics: records what you tap and where you go",
        )
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &["Segment"],
        objc: &["SEG"],
        java: &["com.segment."],
        files: &["segment"],
        ..lib("Segment", "collects analytics events and forwards them")
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        objc: &["Countly", "CLY"],
        java: &["ly.count."],
        files: &["countly"],
        marks: &["Countly", "countly"],
        ..lib("Countly", "product analytics: sessions, events, crashes")
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        objc: &["Flurry"],
        java: &["com.flurry."],
        files: &["flurry"],
        ..lib("Flurry", "app analytics")
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &["AppsFlyerLib"],
        objc: &["AppsFlyer"],
        java: &["com.appsflyer."],
        files: &["appsflyer"],
        ..lib(
            "AppsFlyer",
            "install attribution: which ad brought you, and what you did next",
        )
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &["Adjust", "AdjustSdk"],
        objc: &["ADJ", "Adjust"],
        java: &["com.adjust."],
        files: &["adjust"],
        ..lib(
            "Adjust",
            "install attribution: which ad brought you, and what you did next",
        )
    },
    Lib {
        counts_for: ANALYTICS,
        modules: &["Branch", "BranchSDK"],
        objc: &["BNC", "Branch"],
        java: &["io.branch."],
        files: &["branch"],
        ..lib("Branch", "deep links and install attribution")
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        modules: &["BrazeKit", "BrazeUI", "BrazeLocation"],
        objc: &["Appboy", "ABK", "Braze"],
        java: &["com.braze.", "com.appboy."],
        files: &["braze", "appboy"],
        ..lib(
            "Braze",
            "marketing campaigns: re-engagement pushes, in-app messages",
        )
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        modules: &["OneSignal", "OneSignalFramework"],
        objc: &["OneSignal", "OSNotification", "OSInAppMessage"],
        java: &["com.onesignal."],
        files: &["onesignal"],
        ..lib("OneSignal", "push campaigns and in-app messages")
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        modules: &["AirshipCore", "AirshipKit"],
        objc: &["UAirship", "UAPush", "UAInApp"],
        java: &["com.urbanairship."],
        files: &["airship"],
        ..lib("Airship", "push campaigns and in-app messages")
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        objc: &["CleverTap"],
        java: &["com.clevertap."],
        files: &["clevertap"],
        ..lib(
            "CleverTap",
            "engagement platform: segments, re-engagement pushes",
        )
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        objc: &["MoEngage"],
        java: &["com.moengage."],
        files: &["moengage"],
        ..lib(
            "MoEngage",
            "engagement platform: segments, re-engagement pushes",
        )
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        objc: &["Iterable"],
        java: &["com.iterable."],
        files: &["iterable"],
        ..lib("Iterable", "marketing campaigns: pushes, e-mails, in-app")
    },
    Lib {
        counts_for: PUSH,
        adds: Some("notifications"),
        objc: &["Leanplum"],
        java: &["com.leanplum."],
        files: &["leanplum"],
        ..lib("Leanplum", "marketing campaigns and A/B tests")
    },
    Lib {
        counts_for: EXPERIMENTS,
        adds: Some("experiments"),
        objc: &["Optimizely"],
        java: &["com.optimizely."],
        files: &["optimizely"],
        ..lib("Optimizely", "A/B experiments")
    },
    Lib {
        counts_for: EXPERIMENTS,
        adds: Some("experiments"),
        modules: &["LaunchDarkly"],
        objc: &["LDClient", "LaunchDarkly"],
        java: &["com.launchdarkly."],
        files: &["launchdarkly"],
        ..lib("LaunchDarkly", "remote feature flags")
    },
    Lib {
        counts_for: EXPERIMENTS,
        adds: Some("experiments"),
        modules: &["Statsig"],
        objc: &["Statsig"],
        java: &["com.statsig."],
        files: &["statsig"],
        ..lib("Statsig", "A/B experiments and feature flags")
    },
    Lib {
        counts_for: ANALYTICS,
        adds: Some("behaviour_log"),
        modules: &[
            "FacebookCore",
            "FBSDKCoreKit",
            "FacebookLogin",
            "FacebookShare",
        ],
        objc: &["FBSDK"],
        java: &[
            "com.facebook.appevents.",
            "com.facebook.login.",
            "com.facebook.share.",
            "com.facebook.internal.",
            "com.facebook.core.",
            "com.facebook.gamingservices.",
        ],
        files: &["fbsdk", "facebook"],
        ..lib(
            "Facebook SDK",
            "Facebook login/sharing; also reports app events to Meta",
        )
    },
    Lib {
        counts_for: ADS,
        modules: &["GoogleMobileAds"],
        objc: &["GAD"],
        java: &["com.google.android.gms.ads."],
        files: &["googlemobileads"],
        ..lib("Google Mobile Ads", "shows ads")
    },
    Lib {
        counts_for: ADS,
        objc: &["FBAd"],
        java: &["com.facebook.ads."],
        files: &["fbaudiencenetwork"],
        ..lib("Meta Audience Network", "shows ads")
    },
    Lib {
        counts_for: ADS,
        objc: &["AppLovin", "ALSdk", "MAAd"],
        java: &["com.applovin."],
        files: &["applovin"],
        ..lib("AppLovin", "shows ads")
    },
    Lib {
        counts_for: ADS,
        java: &["com.unity3d.ads.", "com.ironsource.", "com.vungle."],
        objc: &["UnityAds", "IronSource", "Vungle"],
        files: &["unityads", "ironsource", "vungle"],
        ..lib("Ad network SDK", "shows ads")
    },
    // ---- not about engagement
    Lib {
        files: &["webrtc", "jingle"],
        modules: &["WebRTC"],
        objc: &["RTC"],
        java: &["org.webrtc."],
        marks: &["WebRTC", "webrtc", "rtc_base"],
        ..lib(
            "WebRTC",
            "real-time audio and video (calls, screen sharing)",
        )
    },
    Lib {
        files: &["sparkle"],
        modules: &["Sparkle"],
        objc: &["SU", "SPU"],
        marks: &["Sparkle", "sparkle:"],
        ..lib("Sparkle", "checks for and installs app updates (macOS)")
    },
    Lib {
        modules: &["SwiftTerm"],
        files: &["swiftterm"],
        ..lib("SwiftTerm", "terminal emulator")
    },
    Lib {
        modules: &["FirebaseCrashlytics"],
        objc: &["FIRCLS", "CLS"],
        java: &["com.google.firebase.crashlytics."],
        files: &["firebasecrashlytics", "crashlytics"],
        ..lib("Crashlytics", "crash reports")
    },
    Lib {
        modules: &[
            "FirebaseCore",
            "FirebaseCoreInternal",
            "FirebaseCoreExtension",
            "FirebaseAuth",
            "FirebaseInstallations",
            "FirebaseAppCheck",
            "FirebaseFirestore",
            "FirebaseStorage",
            "FirebaseDatabase",
            "FirebaseSessions",
            "FirebaseFunctions",
        ],
        objc: &["FIR", "GAC"],
        java: &["com.google.firebase."],
        files: &["firebase"],
        marks: &["Firebase", "firebase"],
        ..lib(
            "Firebase",
            "Google's app backend: sign-in, database, storage",
        )
    },
    Lib {
        modules: &["GoogleUtilities"],
        objc: &["GUL"],
        files: &["googleutilities"],
        ..lib("GoogleUtilities", "helper code used by Firebase")
    },
    Lib {
        modules: &["GoogleDataTransport"],
        objc: &["GDT"],
        files: &["googledatatransport"],
        ..lib(
            "GoogleDataTransport",
            "uploads Firebase/Google telemetry in batches",
        )
    },
    Lib {
        modules: &["AppAuth", "AppAuthCore", "GTMAppAuth"],
        // OIDLoopbackHTTPServer ships these three classes.
        objc: &[
            "OID",
            "HTTPServer$",
            "HTTPConnection$",
            "HTTPServerRequest$",
        ],
        files: &["appauth"],
        ..lib("AppAuth", "sign-in through a web login (OAuth)")
    },
    Lib {
        modules: &["GTMSessionFetcher", "GTMSessionFetcherCore"],
        objc: &["GTM"],
        files: &["gtmsessionfetcher"],
        ..lib("Google Toolbox", "Google networking helpers")
    },
    Lib {
        modules: &["GoogleSignIn", "GoogleSignInSwift"],
        objc: &["GID"],
        files: &["googlesignin"],
        ..lib("Google Sign-In", "sign in with Google")
    },
    Lib {
        modules: &["FBLPromises", "Promises"],
        objc: &["FBLPromise"],
        files: &["fblpromises", "promises"],
        ..lib("Promises", "asynchronous-code helper")
    },
    Lib {
        modules: &["Sentry", "SentrySwiftUI"],
        objc: &["Sentry"],
        java: &["io.sentry."],
        files: &["sentry"],
        ..lib("Sentry", "crash and error reports")
    },
    Lib {
        modules: &["Bugsnag"],
        objc: &["BSG", "Bugsnag"],
        java: &["com.bugsnag."],
        files: &["bugsnag"],
        ..lib("Bugsnag", "crash and error reports")
    },
    Lib {
        objc: &["RCT"],
        java: &["com.facebook.react.", "com.facebook.hermes."],
        files: &["hermes", "react", "reactnative"],
        ..lib("React Native", "cross-platform app framework")
    },
    Lib {
        objc: &["Flutter"],
        java: &["io.flutter."],
        files: &["fluttermacos", "flutter"],
        modules: &["FlutterMacOS", "Flutter"],
        ..lib("Flutter", "cross-platform app framework (engine)")
    },
    Lib {
        files: &[
            "path_provider",
            "shared_preferences",
            "file_picker",
            "flutterpluginregistrant",
            "url_launcher",
            "package_info",
            "device_info",
            "connectivity",
            "sqflite",
            "video_player",
            "webview_flutter",
            "image_picker",
            "local_auth",
            "flutter_secure_storage",
        ],
        modules: &[
            "path_provider_foundation",
            "shared_preferences_foundation",
            "file_picker",
            "url_launcher_macos",
            "url_launcher_ios",
            "package_info_plus",
            "device_info_plus",
        ],
        marks: &["dev.flutter."],
        ..lib(
            "Flutter plugins",
            "standard Flutter add-ons (files, settings, links)",
        )
    },
    Lib {
        modules: &["Alamofire"],
        files: &["alamofire"],
        ..lib("Alamofire", "networking")
    },
    Lib {
        objc: &["AF"],
        files: &["afnetworking"],
        ..lib("AFNetworking", "networking")
    },
    Lib {
        objc: &["SDWebImage", "SDImage", "SDAnimated"],
        modules: &["SDWebImage"],
        files: &["sdwebimage"],
        ..lib("SDWebImage", "downloads and caches images")
    },
    Lib {
        modules: &["Kingfisher"],
        files: &["kingfisher"],
        ..lib("Kingfisher", "downloads and caches images")
    },
    Lib {
        modules: &["Nuke", "NukeUI"],
        files: &["nuke"],
        ..lib("Nuke", "downloads and caches images")
    },
    Lib {
        modules: &["Lottie"],
        objc: &["LOT"],
        java: &["com.airbnb.lottie."],
        files: &["lottie"],
        ..lib("Lottie", "plays vector animations")
    },
    Lib {
        modules: &["RealmSwift", "Realm"],
        objc: &["RLM"],
        java: &["io.realm."],
        files: &["realm"],
        ..lib("Realm", "on-device database")
    },
    Lib {
        modules: &["SwiftProtobuf"],
        objc: &["GPB"],
        java: &["com.google.protobuf."],
        files: &["protobuf"],
        ..lib("Protocol Buffers", "data encoding")
    },
    Lib {
        objc: &["GRPC"],
        java: &["io.grpc."],
        files: &["grpc"],
        ..lib("gRPC", "networking")
    },
    Lib {
        modules: &["RxSwift", "RxCocoa", "RxRelay"],
        java: &["io.reactivex.", "rx."],
        files: &["rxswift", "rxcocoa"],
        ..lib("Rx", "reactive-programming helper")
    },
    Lib {
        modules: &["SnapKit"],
        files: &["snapkit"],
        ..lib("SnapKit", "screen layout helper")
    },
    Lib {
        modules: &["Starscream"],
        files: &["starscream"],
        ..lib("Starscream", "WebSocket connections")
    },
    Lib {
        modules: &["GRDB"],
        files: &["grdb", "sqlcipher"],
        ..lib("GRDB", "on-device database")
    },
    Lib {
        files: &["ssl", "crypto", "openssl", "boringssl"],
        objc: &["OpenSSL"],
        ..lib("OpenSSL / BoringSSL", "encryption")
    },
    Lib {
        files: &["llvm"],
        marks: &["llvm::", "LLVM"],
        ..lib("LLVM", "compiler toolkit (disassembly, code generation)")
    },
    Lib {
        files: &["c++_shared", "c++abi"],
        ..lib("C++ runtime", "standard C++ library")
    },
    Lib {
        java: &["com.google.android.exoplayer2.", "androidx.media3."],
        files: &["exoplayer"],
        ..lib("ExoPlayer", "video and audio playback")
    },
    Lib {
        java: &["com.bumptech.glide."],
        ..lib("Glide", "downloads and caches images")
    },
    Lib {
        java: &[
            "com.facebook.imagepipeline.",
            "com.facebook.drawee.",
            "com.facebook.fresco.",
        ],
        files: &["imagepipeline"],
        ..lib("Fresco", "downloads and caches images")
    },
    Lib {
        java: &["com.squareup.", "okhttp3.", "okio.", "retrofit2."],
        ..lib("Square libraries", "networking and JSON (OkHttp, Retrofit)")
    },
    Lib {
        java: &["com.google.gson.", "com.fasterxml.", "org.json."],
        ..lib("JSON libraries", "reading and writing JSON")
    },
    Lib {
        java: &["com.google.common.", "dagger.", "javax.inject."],
        ..lib("Guava / Dagger", "general-purpose Java helpers")
    },
    Lib {
        java: &["com.airbnb.epoxy."],
        ..lib("Epoxy", "list-screen building helper")
    },
    Lib {
        java: &["com.google.android.material."],
        ..lib("Material Components", "standard Android UI widgets")
    },
    Lib {
        java: &["com.google.android.gms.", "com.google.android.play."],
        ..lib(
            "Google Play services",
            "Google sign-in, maps, location, updates",
        )
    },
    Lib {
        java: &[
            "androidx.",
            "android.",
            "kotlin.",
            "kotlinx.",
            "java.",
            "javax.",
            "dalvik.",
            "sun.",
            "org.xmlpull.",
            "org.intellij.",
            "org.jetbrains.",
        ],
        ..lib(
            "Android / Kotlin toolkit",
            "standard building blocks (lists, screens, coroutines)",
        )
    },
];

fn objc_prefix(class: &str, p: &str) -> bool {
    if let Some(exact) = p.strip_suffix('$') {
        return class == exact;
    }
    let Some(rest) = class.strip_prefix(p) else {
        return false;
    };
    let next = rest.chars().next();
    if p.ends_with(|c: char| c.is_ascii_uppercase()) {
        next.is_some_and(|c| c.is_ascii_uppercase())
    } else {
        !next.is_some_and(|c| c.is_ascii_lowercase())
    }
}

/// Library a code file belongs to, from its path inside the app
/// (`Contents/Frameworks/WebRTC.framework`, `lib/arm64-v8a/libflutter.so`).
pub fn by_file(path: &str) -> Option<u16> {
    // The innermost framework / dylib / .so component names the library.
    let comp = path
        .split(['/', '!'])
        .rev()
        .find(|c| c.ends_with(".framework") || c.ends_with(".dylib") || c.ends_with(".so"))?;
    let stem = comp.split('.').next().unwrap_or(comp).to_ascii_lowercase();
    let stem = stem.strip_prefix("lib").unwrap_or(&stem);
    if stem.is_empty() {
        return None;
    }
    LIBS.iter()
        .position(|l| l.files.iter().any(|f| stem.starts_with(f)))
        .map(|i| i as u16)
}

/// Library a native class belongs to: its Swift module (`FirebaseAuth.X`)
/// or Objective-C prefix (`GULSwizzler`, a category `X(GACFoo)` too).
pub fn by_class(class: &str) -> Option<u16> {
    if class.starts_with("llvm::") {
        return find("LLVM");
    }
    // C++ standard library types (radare2 lists their vtables as classes).
    if class.starts_with("std::")
        || class.starts_with("__gnu_cxx::")
        || class.starts_with("__cxxabiv1::")
    {
        return find("C++ runtime");
    }
    // SwiftPM resource-bundle finders: `GoogleUtilities_GoogleUtilities_Logger_SWIFTPM_MODULE_BUNDLER_FINDER`.
    if let Some(pkg) = class.strip_suffix("_SWIFTPM_MODULE_BUNDLER_FINDER") {
        return pkg.split('_').find_map(|seg| {
            LIBS.iter()
                .position(|l| l.modules.contains(&seg))
                .map(|i| i as u16)
        });
    }
    if let Some((module, _)) = class.split_once('.')
        && !module.is_empty()
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return LIBS
            .iter()
            .position(|l| l.modules.contains(&module))
            .map(|i| i as u16);
    }
    // Private helpers often carry a leading underscore (`_GACURLSession…`).
    let class = class.trim_start_matches('_');
    let (base, cat) = match class.split_once('(') {
        Some((b, c)) => (b, Some(c.trim_end_matches(')'))),
        None => (class, None),
    };
    for name in cat.into_iter().chain([base]) {
        if let Some(i) = LIBS
            .iter()
            .position(|l| l.objc.iter().any(|p| objc_prefix(name, p)))
        {
            return Some(i as u16);
        }
    }
    None
}

/// Library a Java class (`org.webrtc.PeerConnection`) belongs to.
pub fn by_java(class: &str) -> Option<u16> {
    LIBS.iter()
        .position(|l| l.java.iter().any(|p| class.starts_with(p)))
        .map(|i| i as u16)
}

/// Library a piece of text belongs to, from markers inside it.
pub fn by_text(s: &str) -> Option<u16> {
    LIBS.iter()
        .position(|l| l.marks.iter().any(|m| s.contains(m)))
        .map(|i| i as u16)
}

pub fn get(i: u16) -> &'static Lib {
    &LIBS[i as usize]
}

/// Index of a library by name (tests, callers).
pub fn find(name: &str) -> Option<u16> {
    LIBS.iter().position(|l| l.name == name).map(|i| i as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(i: Option<u16>) -> &'static str {
        i.map(|i| get(i).name).unwrap_or("app")
    }

    #[test]
    fn recognises_libraries() {
        assert_eq!(
            name(by_file("Contents/Frameworks/WebRTC.framework")),
            "WebRTC"
        );
        assert_eq!(
            name(by_file("Contents/Frameworks/Sparkle.framework")),
            "Sparkle"
        );
        assert_eq!(
            name(by_file(
                "base.apk!/lib/arm64-v8a/libjingle_peerconnection_so.so"
            )),
            "WebRTC"
        );
        assert_eq!(name(by_file("Contents/MacOS/Macky")), "app");
        assert_eq!(name(by_file("Frameworks/TelegramCore.framework")), "app");
        assert_eq!(
            name(by_class("FirebaseAuth.VerifyClientResponse")),
            "Firebase"
        );
        assert_eq!(name(by_class("FIRAnalytics")), "Firebase Analytics");
        assert_eq!(name(by_class("FIRAnalyticsConfiguration")), "Firebase");
        assert_eq!(
            name(by_class(
                "GoogleUtilities_GoogleUtilities_Logger_SWIFTPM_MODULE_BUNDLER_FINDER"
            )),
            "GoogleUtilities"
        );
        assert_eq!(name(by_class("FIRUser")), "Firebase");
        assert_eq!(name(by_class("GULAppDelegateSwizzler")), "GoogleUtilities");
        assert_eq!(name(by_class("OIDExternalUserAgentMac")), "AppAuth");
        assert_eq!(name(by_class("SUAppcastItem")), "Sparkle");
        assert_eq!(
            name(by_class("DCAppAttestService(GACAppAttestService)")),
            "Firebase"
        );
        assert_eq!(name(by_class("SwiftTerm.TerminalView")), "SwiftTerm");
        assert_eq!(name(by_class("Macky.ConnectionManager")), "app");
        assert_eq!(name(by_class("ADSupportQueueModel")), "app");
        assert_eq!(name(by_class("SentryClient")), "Sentry");
        assert_eq!(name(by_class("_GACURLSessionDataResponse")), "Firebase");
        assert_eq!(name(by_class("HTTPServer")), "AppAuth");
        assert_eq!(name(by_class("HTTPServerX")), "app");
        assert_eq!(
            name(by_class("std::__1::basic_string<char,")),
            "C++ runtime"
        );
        assert_eq!(name(by_class("Sentryish")), "app");
        assert_eq!(name(by_class("WATimeSpentMonitor")), "app");
        assert_eq!(
            name(by_java("androidx.recyclerview.widget.GapWorker")),
            "Android / Kotlin toolkit"
        );
        assert_eq!(
            name(by_java("com.google.firebase.analytics.FirebaseAnalytics")),
            "Firebase Analytics"
        );
        assert_eq!(name(by_java("com.example.feed.ReelsViewer")), "app");
        assert_eq!(
            name(by_text("WebRTC-Aec3SuppressorNearendMaxIncFactorOverride")),
            "WebRTC"
        );
    }
}

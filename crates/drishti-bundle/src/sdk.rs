//! "What is it built from, and what can it do" — third-party SDK
//! fingerprints and capability extraction. Detection is evidence-based: a
//! match names the exact framework/key that produced it, so findings are
//! auditable rather than guessed.

use crate::plist::Plist;
use serde::Serialize;

/// A third-party SDK recognized inside the bundle.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Sdk {
    pub name: String,
    pub category: &'static str,
    /// The framework/library name that matched.
    pub evidence: String,
}

/// A platform capability the app can use, with where we saw it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Capability {
    pub name: &'static str,
    /// `entitlement`, `privacy-usage`, `background-mode`, or `framework`.
    pub source: &'static str,
    /// The exact key/value behind it (e.g. the Info.plist key).
    pub detail: String,
}

/// (needle in a framework/library name, SDK name, category). Lowercased match.
const SDK_FINGERPRINTS: &[(&str, &str, &str)] = &[
    ("fbsdk", "Facebook SDK", "social/ads"),
    ("facebook", "Facebook SDK", "social/ads"),
    ("firebase", "Firebase", "backend/analytics"),
    ("firanalytics", "Firebase Analytics", "analytics"),
    ("crashlytics", "Crashlytics", "crash-reporting"),
    ("fabric", "Fabric", "crash-reporting"),
    ("googlemaps", "Google Maps SDK", "maps"),
    ("gtm", "Google Tag Manager", "analytics"),
    ("googlesignin", "Google Sign-In", "auth"),
    ("sentry", "Sentry", "crash-reporting"),
    ("bugsnag", "Bugsnag", "crash-reporting"),
    ("instabug", "Instabug", "diagnostics"),
    ("appsflyer", "AppsFlyer", "attribution"),
    ("adjust", "Adjust", "attribution"),
    ("branch", "Branch", "deep-linking"),
    ("mixpanel", "Mixpanel", "analytics"),
    ("amplitude", "Amplitude", "analytics"),
    ("segment", "Segment", "analytics"),
    ("analytics", "Analytics SDK", "analytics"),
    ("flurry", "Flurry", "analytics"),
    ("onesignal", "OneSignal", "push"),
    ("urbanairship", "Airship", "push"),
    ("intercom", "Intercom", "support"),
    ("zendesk", "Zendesk", "support"),
    ("stripe", "Stripe", "payments"),
    ("braintree", "Braintree", "payments"),
    ("alamofire", "Alamofire", "networking"),
    ("afnetworking", "AFNetworking", "networking"),
    ("sdwebimage", "SDWebImage", "image-loading"),
    ("kingfisher", "Kingfisher", "image-loading"),
    ("nuke", "Nuke", "image-loading"),
    ("lottie", "Lottie", "animation"),
    ("realm", "Realm", "database"),
    ("sqlcipher", "SQLCipher", "database/crypto"),
    ("grdb", "GRDB", "database"),
    ("openssl", "OpenSSL", "crypto"),
    ("boringssl", "BoringSSL", "crypto"),
    ("libsignal", "libsignal", "crypto/messaging"),
    ("sparkle", "Sparkle", "auto-update"),
    ("hermes", "React Native (Hermes)", "cross-platform"),
    ("rctbridge", "React Native", "cross-platform"),
    ("flutter", "Flutter", "cross-platform"),
    ("cordova", "Cordova", "cross-platform"),
    ("capacitor", "Capacitor", "cross-platform"),
    ("unity", "Unity", "game-engine"),
    ("rxswift", "RxSwift", "reactive"),
    ("rxcocoa", "RxCocoa", "reactive"),
    ("snapkit", "SnapKit", "ui-layout"),
    ("swiftyjson", "SwiftyJSON", "json"),
    ("protobuf", "Protocol Buffers", "serialization"),
    ("grpc", "gRPC", "networking"),
    ("webrtc", "WebRTC", "realtime-media"),
];

/// Detect SDKs from embedded framework names and linked library paths.
pub fn detect_sdks(names: &[String]) -> Vec<Sdk> {
    let mut out: Vec<Sdk> = Vec::new();
    for raw in names {
        let lower = raw.to_lowercase();
        for (needle, name, category) in SDK_FINGERPRINTS {
            if lower.contains(needle) {
                // De-duplicate by SDK name, keeping the first evidence.
                if !out.iter().any(|s| s.name == *name) {
                    out.push(Sdk {
                        name: (*name).to_string(),
                        category,
                        evidence: raw.clone(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Privacy-sensitive Info.plist usage keys → human capability.
const USAGE_KEYS: &[(&str, &str)] = &[
    ("NSCameraUsageDescription", "Camera"),
    ("NSMicrophoneUsageDescription", "Microphone"),
    ("NSLocationWhenInUseUsageDescription", "Location (in use)"),
    (
        "NSLocationAlwaysAndWhenInUseUsageDescription",
        "Location (always)",
    ),
    ("NSLocationAlwaysUsageDescription", "Location (always)"),
    ("NSContactsUsageDescription", "Contacts"),
    ("NSPhotoLibraryUsageDescription", "Photo library"),
    ("NSPhotoLibraryAddUsageDescription", "Photo library (add)"),
    ("NSFaceIDUsageDescription", "Face ID"),
    ("NSBluetoothAlwaysUsageDescription", "Bluetooth"),
    ("NSBluetoothPeripheralUsageDescription", "Bluetooth"),
    ("NSCalendarsUsageDescription", "Calendar"),
    ("NSRemindersUsageDescription", "Reminders"),
    ("NSUserTrackingUsageDescription", "Ad tracking (ATT)"),
    ("NSHealthShareUsageDescription", "Health (read)"),
    ("NSHealthUpdateUsageDescription", "Health (write)"),
    ("NSMotionUsageDescription", "Motion & fitness"),
    ("NSSpeechRecognitionUsageDescription", "Speech recognition"),
    ("NSLocalNetworkUsageDescription", "Local network"),
    ("NSAppleMusicUsageDescription", "Media library"),
    ("NSSiriUsageDescription", "Siri"),
];

/// Entitlement keys → capability (presence of the key is the signal).
const ENTITLEMENT_KEYS: &[(&str, &str)] = &[
    ("aps-environment", "Push notifications"),
    ("com.apple.developer.associated-domains", "Universal links"),
    ("com.apple.security.application-groups", "App groups"),
    ("keychain-access-groups", "Shared keychain"),
    ("com.apple.developer.icloud-services", "iCloud"),
    ("com.apple.developer.icloud-container-identifiers", "iCloud"),
    ("com.apple.developer.in-app-payments", "Apple Pay"),
    ("com.apple.developer.healthkit", "HealthKit"),
    (
        "com.apple.developer.networking.vpn.api",
        "VPN / network extension",
    ),
    (
        "com.apple.developer.networking.networkextension",
        "Network extension",
    ),
    ("com.apple.developer.siri", "SiriKit"),
    (
        "com.apple.developer.devicecheck.appattest-environment",
        "App Attest",
    ),
    (
        "com.apple.developer.authentication-services.autofill-credential-provider",
        "Password AutoFill",
    ),
    ("com.apple.developer.applesignin", "Sign in with Apple"),
    ("com.apple.security.app-sandbox", "App Sandbox"),
];

/// Background execution modes (UIBackgroundModes array values).
const BACKGROUND_MODES: &[(&str, &str)] = &[
    ("audio", "Background audio"),
    ("location", "Background location"),
    ("voip", "VoIP"),
    ("fetch", "Background fetch"),
    ("remote-notification", "Remote notifications"),
    ("processing", "Background processing"),
    ("bluetooth-central", "Bluetooth (central)"),
    ("bluetooth-peripheral", "Bluetooth (peripheral)"),
];

/// Extract capabilities from a bundle's Info.plist.
pub fn capabilities_from_info(info: &Plist) -> Vec<Capability> {
    let mut out = Vec::new();
    for (key, name) in USAGE_KEYS {
        if let Some(reason) = info.get_str(key) {
            out.push(Capability {
                name,
                source: "privacy-usage",
                detail: reason.to_string(),
            });
        }
    }
    if let Some(modes) = info.get("UIBackgroundModes").and_then(Plist::as_array) {
        for m in modes {
            if let Some(s) = m.as_str()
                && let Some((_, name)) = BACKGROUND_MODES.iter().find(|(k, _)| *k == s)
            {
                out.push(Capability {
                    name,
                    source: "background-mode",
                    detail: s.to_string(),
                });
            }
        }
    }
    out
}

/// Extract capabilities from an entitlements plist.
pub fn capabilities_from_entitlements(ent: &Plist) -> Vec<Capability> {
    let mut out = Vec::new();
    for (key, name) in ENTITLEMENT_KEYS {
        if ent.get(key).is_some() {
            out.push(Capability {
                name,
                source: "entitlement",
                detail: (*key).to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_detection_dedups_and_categorizes() {
        let names = vec![
            "FBSDKCoreKit.framework".to_string(),
            "FBSDKLoginKit.framework".to_string(),
            "Sentry.framework".to_string(),
            "libswiftCore.dylib".to_string(),
        ];
        let sdks = detect_sdks(&names);
        assert!(sdks.iter().any(|s| s.name == "Facebook SDK"));
        assert!(sdks.iter().any(|s| s.name == "Sentry"));
        // Facebook matched twice but appears once.
        assert_eq!(sdks.iter().filter(|s| s.name == "Facebook SDK").count(), 1);
    }

    #[test]
    fn capabilities_from_usage_and_background() {
        let x = r#"<plist><dict>
            <key>NSCameraUsageDescription</key><string>to scan QR codes</string>
            <key>UIBackgroundModes</key><array><string>audio</string><string>voip</string></array>
        </dict></plist>"#;
        let p = Plist::parse(x.as_bytes()).unwrap();
        let caps = capabilities_from_info(&p);
        assert!(
            caps.iter()
                .any(|c| c.name == "Camera" && c.detail == "to scan QR codes")
        );
        assert!(caps.iter().any(|c| c.name == "Background audio"));
        assert!(caps.iter().any(|c| c.name == "VoIP"));
    }
}

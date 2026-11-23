//! **Data-collection inventory** — what an app can learn about the device and
//! the person using it, and where in the code that happens.
//!
//! Name matching (the attention map) tells you which parts of the code look
//! engaging. This does the complementary and more uncomfortable job: it lists
//! every privacy-relevant *input* an app can reach — battery and charging
//! state, screen, motion, clipboard, location, contacts, photos, the
//! advertising ID, the list of installed apps, network and SIM details — and
//! says, for each one, whether it is
//!
//! * **declared** in the bundle (an Info.plist usage key or an Android
//!   permission), and
//! * **reachable in code** (an API import, an Objective-C selector, a class
//!   name, a string literal or a Dalvik method reference that names it).
//!
//! A source that is reachable but not declared, where the platform requires a
//! declaration, is the interesting case: the code can read it even though the
//! store listing and the permission prompt do not mention it. A source that is
//! declared but not reachable is dead capability left in the build.
//!
//! Evidence is by name, exactly like the attention map, and the same honest
//! caveat applies: a name means the code *can* read the signal, not that it is
//! switched on. Every report states that limit.
//!
//! Pure module plus a self-contained gatherer; nothing here executes the app.

use crate::plist::Plist;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

/// Most strings read from a native image, and most code files scanned per app.
const MAX_STRINGS: usize = 250_000;
/// Most embedded framework binaries scanned in one `.app`.
const MAX_FRAMEWORKS: usize = 24;
/// Evidence samples kept per source (the hit count is still exact).
const MAX_EVIDENCE: usize = 12;

/// One privacy-relevant data source and how to recognise it.
#[derive(Debug, Clone, Copy)]
pub struct Source {
    pub id: &'static str,
    pub title: &'static str,
    /// `device-state`, `identity`, `sensors`, `personal-data`, `app-context`.
    pub group: &'static str,
    /// What it is, in plain words.
    pub what: &'static str,
    /// What an app can do with it / why it matters.
    pub risk: &'static str,
    /// Typically sent to the app's servers (telemetry), so a reachable one is
    /// a data-flow to check.
    pub can_leave_device: bool,
    /// Lowercase substrings matched against native imports, Objective-C
    /// selectors, class names and string literals.
    pub native: &'static [&'static str],
    /// Lowercase substrings matched against `class.method`, class names and
    /// string literals from the DEX files.
    pub android: &'static [&'static str],
    /// Info.plist keys that declare this capability.
    pub plist: &'static [&'static str],
    /// Android permissions that declare this capability.
    pub perm: &'static [&'static str],
}

/// The catalogue. Ordered by group for a readable report.
pub const CATALOG: &[Source] = &[
    // ---- device state ----------------------------------------------------
    Source {
        id: "battery",
        title: "Battery & charging state",
        group: "device-state",
        what: "The battery level, whether the phone is plugged in / charging, and low-power or thermal mode.",
        risk: "Lets an app schedule work (prefetch, upload, a refresh) for when you are charging and not watching — and, combined with everything else, it is a device fingerprint.",
        can_leave_device: true,
        native: &[
            "batterylevel",
            "batterystate",
            "batterymonitoringenabled",
            "islowpowermodeenabled",
            "lowpowermodeenabled",
            "thermalstate",
            "processinfo.processinfo",
        ],
        android: &[
            "batterymanager",
            "action_battery_changed",
            "extra_level",
            "extra_plugged",
            "battery_property_",
        ],
        plist: &[],
        perm: &[],
    },
    Source {
        id: "screen",
        title: "Screen & display",
        group: "device-state",
        what: "Screen brightness and whether the screen is on, dimmed, locked or being screenshotted.",
        risk: "Brightness and screen-on time are engagement and context signals; screenshot detection is a surveillance feature.",
        can_leave_device: true,
        native: &[
            "screenbrightness",
            "uiscree",
            "screenshots",
            "userinterfacestyle",
        ],
        android: &[
            "screen_brightness",
            "settings.system.screen",
            "displaymanager",
            "screenshotevent",
        ],
        plist: &[],
        perm: &[],
    },
    Source {
        id: "device-clock",
        title: "System clock, uptime & locale",
        group: "device-state",
        what: "Time since boot, the device clock, time zone, language and region settings.",
        risk: "Used for cohorts and time-based nudges, and is a strong fingerprinting input when combined with network and device details.",
        can_leave_device: true,
        native: &[
            "systemuptime",
            "mach_absolute_time",
            "nslocale",
            "currentlocale",
        ],
        android: &[
            "elapsedrealtime",
            "currenttimemillis",
            "gettimezone",
            "locale.getdefault",
        ],
        plist: &[],
        perm: &[],
    },
    // ---- identity --------------------------------------------------------
    Source {
        id: "advertising-id",
        title: "Advertising ID",
        group: "identity",
        what: "The resettable advertising identifier (IDFA on iOS, GAID on Android) and whether tracking was allowed.",
        risk: "The cross-app tracking handle used by ad and analytics SDKs to join your activity across apps.",
        can_leave_device: true,
        native: &[
            "advertisingidentifier",
            "asisidentifiermanager",
            "isadvertisingtrackingenabled",
        ],
        android: &[
            "advertisingidclient",
            "getadvertisingid",
            "com.google.android.gms.ads.identifier",
        ],
        plist: &["NSUserTrackingUsageDescription"],
        perm: &[],
    },
    Source {
        id: "device-identifier",
        title: "Hardware identifiers",
        group: "identity",
        what: "Vendor ID, IMEI/serial, SIM details, MAC address and similar identifiers that survive an app reinstall.",
        risk: "Persistent identifiers defeat the advertising ID's reset and let an app recognise the same device across installs and apps.",
        can_leave_device: true,
        native: &["identifierforvendor", "openudid", "idfv"],
        android: &[
            "getimei",
            "getdeviceid",
            "getsubscriberid",
            "getsimserialnumber",
            "android_id",
            "build.getserial",
            "getmacaddress",
        ],
        plist: &[],
        perm: &["READ_PHONE_STATE"],
    },
    Source {
        id: "device-fingerprint",
        title: "Device model & build",
        group: "identity",
        what: "Hardware model, manufacturer, OS build and system properties.",
        risk: "The stable half of a fingerprint; with screen size, locale and network it can identify a device without a permission.",
        can_leave_device: true,
        native: &["hw.machine", "hw.model", "sysctlbyname"],
        android: &[
            "build.model",
            "build.manufacturer",
            "build.fingerprint",
            "systemproperties",
        ],
        plist: &[],
        perm: &[],
    },
    // ---- sensors ---------------------------------------------------------
    Source {
        id: "location",
        title: "Location",
        group: "sensors",
        what: "Precise or coarse location, background location updates, visits and significant-location changes.",
        risk: "Home, work, movements and where you were when you opened the app — the most sensitive signal most apps can collect.",
        can_leave_device: true,
        native: &[
            "cllocationmanager",
            "requestwheninuse",
            "requestalwaysauthorization",
            "startupdatinglocation",
            "significantlocationchange",
            "clvisit",
        ],
        android: &[
            "locationmanager",
            "fusedlocation",
            "requestlocationupdates",
            "getlastknownlocation",
        ],
        plist: &[
            "NSLocationWhenInUseUsageDescription",
            "NSLocationAlwaysAndWhenInUseUsageDescription",
            "NSLocationAlwaysUsageDescription",
        ],
        perm: &[
            "ACCESS_FINE_LOCATION",
            "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        ],
    },
    Source {
        id: "motion",
        title: "Motion & fitness",
        group: "sensors",
        what: "Accelerometer, gyroscope and pedometer — how you move, walk and hold the phone.",
        risk: "Infers physical activity, sleep and pickup patterns, and — at high rate — can be abused as a side-channel.",
        can_leave_device: true,
        native: &[
            "cmmotionmanager",
            "cmpedometer",
            "accelerometer",
            "gyro",
            "coremotion",
        ],
        android: &[
            "sensormanager",
            "type_accelerometer",
            "type_gyroscope",
            "type_step_counter",
        ],
        plist: &["NSMotionUsageDescription"],
        perm: &["ACTIVITY_RECOGNITION", "BODY_SENSORS"],
    },
    Source {
        id: "clipboard",
        title: "Clipboard",
        group: "sensors",
        what: "Whatever is on the system clipboard — text and, briefly, images you copied.",
        risk: "Silently reading the clipboard captures passwords, links, 2FA codes and message content copied from another app.",
        can_leave_device: true,
        native: &["pasteboard", "uipasteboard", "generalpasteboard"],
        android: &["clipboardmanager", "getprimaryclip"],
        plist: &[],
        perm: &[],
    },
    Source {
        id: "camera",
        title: "Camera",
        group: "sensors",
        what: "The camera (front or back) and photo/video capture.",
        risk: "Consent-gated by the OS, but the reason you gave and what the frames are used for can differ.",
        can_leave_device: true,
        native: &["avcapturedevice", "avcapturesession", "uiimagepicker"],
        android: &["mediarecorder", "camera2", "android.hardware.camera"],
        plist: &["NSCameraUsageDescription"],
        perm: &["CAMERA"],
    },
    Source {
        id: "microphone",
        title: "Microphone",
        group: "sensors",
        what: "Audio capture and the audio session.",
        risk: "Audio can carry speech and ambient context; an app that holds the mic in the background is a surveillance risk.",
        can_leave_device: true,
        native: &[
            "avaudiosession",
            "avaudiorecorder",
            "requestrecordpermission",
        ],
        android: &[
            "audiorecord",
            "mediarecorder.setaudiosource",
            "audio_source_mic",
        ],
        plist: &["NSMicrophoneUsageDescription"],
        perm: &["RECORD_AUDIO"],
    },
    Source {
        id: "bluetooth",
        title: "Bluetooth & nearby devices",
        group: "sensors",
        what: "Scanning for and connecting to nearby Bluetooth devices.",
        risk: "Nearby devices are a proxy for who you are with and where you are.",
        can_leave_device: true,
        native: &["cbcentralmanager", "cbperipheral", "corebluetooth"],
        android: &["bluetoothadapter", "bluetoothgatt", "startlescan"],
        plist: &[
            "NSBluetoothAlwaysUsageDescription",
            "NSBluetoothPeripheralUsageDescription",
        ],
        perm: &["BLUETOOTH_SCAN", "BLUETOOTH_CONNECT"],
    },
    // ---- personal data ---------------------------------------------------
    Source {
        id: "contacts",
        title: "Contacts & address book",
        group: "personal-data",
        what: "Every contact on the phone, and sometimes the address book's photos and notes.",
        risk: "A social graph; uploading contacts maps the people around you whether or not they use the app.",
        can_leave_device: true,
        native: &["cncontactstore", "abaddressbook", "cncontactfetchrequest"],
        android: &["contactscontract", "rawcontacts"],
        plist: &["NSContactsUsageDescription"],
        perm: &["READ_CONTACTS", "WRITE_CONTACTS"],
    },
    Source {
        id: "photos",
        title: "Photos & media",
        group: "personal-data",
        what: "The photo/video library and, on Android, shared media storage.",
        risk: "Photos carry EXIF location, faces and metadata far beyond the one image the user meant to share.",
        can_leave_device: true,
        native: &["phphotolibrary", "phasset", "phfetchresult"],
        android: &["mediastore", "mediastore.images", "mediastore.video"],
        plist: &[
            "NSPhotoLibraryUsageDescription",
            "NSPhotoLibraryAddUsageDescription",
        ],
        perm: &[
            "READ_MEDIA_IMAGES",
            "READ_MEDIA_VIDEO",
            "READ_EXTERNAL_STORAGE",
        ],
    },
    Source {
        id: "calendar",
        title: "Calendar & reminders",
        group: "personal-data",
        what: "Your calendars and reminders, including attendees and free/busy times.",
        risk: "Reveals meetings, travel and the people you spend time with.",
        can_leave_device: true,
        native: &["ekeventstore", "ekcalendar"],
        android: &["calendarcontract"],
        plist: &["NSCalendarsUsageDescription", "NSRemindersUsageDescription"],
        perm: &["READ_CALENDAR", "WRITE_CALENDAR"],
    },
    Source {
        id: "health",
        title: "Health & fitness data",
        group: "personal-data",
        what: "Health records, workouts, heart rate and related sensors.",
        risk: "The most sensitive category on the phone; its misuse is often illegal as well as unethical.",
        can_leave_device: true,
        native: &["hkhealthstore", "hkworkout"],
        android: &["healthconnect", "androidx.health"],
        plist: &[
            "NSHealthShareUsageDescription",
            "NSHealthUpdateUsageDescription",
        ],
        perm: &["BODY_SENSORS", "ACTIVITY_RECOGNITION"],
    },
    Source {
        id: "biometrics",
        title: "Biometric / face unlock",
        group: "personal-data",
        what: "Face ID / Touch ID and the on-device biometric prompt.",
        risk: "By itself the raw template never leaves the phone; the risk is what the app gates (payments, secrets) and any local fallback it adds.",
        can_leave_device: false,
        native: &["lacontext", "evaluatepolicy", "labiometrytype"],
        android: &["biometricprompt", "fingerprintmanager"],
        plist: &["NSFaceIDUsageDescription"],
        perm: &["USE_BIOMETRIC"],
    },
    Source {
        id: "telephony",
        title: "Phone, SMS & call log",
        group: "personal-data",
        what: "Phone number, SMS/MMS messages, call log.",
        risk: "Messages and call history are the private life of the device; Play restricts these permissions tightly.",
        can_leave_device: true,
        native: &["ctcarrier", "cttelephony"],
        android: &[
            "telephonymanager",
            "getline1number",
            "content://sms",
            "calldisposition",
        ],
        plist: &[],
        perm: &[
            "READ_SMS",
            "RECEIVE_SMS",
            "READ_CALL_LOG",
            "READ_PHONE_NUMBERS",
        ],
    },
    // ---- app & network context -------------------------------------------
    Source {
        id: "installed-apps",
        title: "Other apps installed",
        group: "app-context",
        what: "Which other apps are present, by probing URL schemes or querying the package list.",
        risk: "The set of apps you have is itself a behavioural profile, and a negative signal for surveillance (a missing app is as telling as a present one).",
        can_leave_device: true,
        native: &["canopenurl", "lsapplicationqueries"],
        android: &[
            "getinstalledpackages",
            "getinstalledapplications",
            "queryintentactivities",
        ],
        plist: &["LSApplicationQueriesSchemes"],
        perm: &["QUERY_ALL_PACKAGES"],
    },
    Source {
        id: "usage-stats",
        title: "App usage & screen time",
        group: "app-context",
        what: "How much you use this and other apps, and when.",
        risk: "A direct digital-behaviour record; a key signal for engagement tuning and for anything that watches the device.",
        can_leave_device: true,
        native: &[],
        android: &["usagestatsmanager", "queryusagestats", "usagestats"],
        plist: &[],
        perm: &["PACKAGE_USAGE_STATS"],
    },
    Source {
        id: "network-state",
        title: "Network & SIM details",
        group: "app-context",
        what: "Connection type, carrier name, network operator and whether you are on Wi-Fi or mobile.",
        risk: "Reveals your carrier and rough setting; used to schedule uploads and as a fingerprint.",
        can_leave_device: true,
        native: &[
            "nwpathmonitor",
            "scnetworkreachability",
            "cttelephonynetworkinfo",
            "carriername",
        ],
        android: &[
            "connectivitymanager",
            "activenetworkinfo",
            "networkcapabilities",
            "getnetworkoperator",
        ],
        plist: &[],
        perm: &["ACCESS_NETWORK_STATE"],
    },
    Source {
        id: "local-network",
        title: "Local network",
        group: "app-context",
        what: "Devices on the same Wi-Fi network (discovery, service browsing).",
        risk: "Finds other devices in your home — printers, TVs, the people you live with.",
        can_leave_device: true,
        native: &[
            "nwlistener",
            "nw_browser",
            "bonjour",
            "dnssd",
            "networkservicebrowser",
        ],
        android: &[],
        plist: &["NSLocalNetworkUsageDescription"],
        perm: &["NEARBY_WIFI_DEVICES"],
    },
    Source {
        id: "notifications",
        title: "Push notifications",
        group: "app-context",
        what: "The ability to wake the app and show notifications, including at times the app chooses.",
        risk: "Not a data source on its own, but the return channel that nudges engagement, and its payload can carry anything.",
        can_leave_device: false,
        native: &[
            "unusernotificationcenter",
            "requestauthorizationwithoptions",
        ],
        android: &["notificationmanager", "notificationchannel"],
        plist: &[],
        perm: &["POST_NOTIFICATIONS"],
    },
    Source {
        id: "keystore",
        title: "Keychain / Keystore",
        group: "app-context",
        what: "Encrypted storage for secrets, tokens and keys.",
        risk: "Not a collection source, but shows whether the app protects what it stores, or leaves it readable.",
        can_leave_device: false,
        native: &["seckeychain", "secitemadd", "secitemcopymatching"],
        android: &["java.security.keystore", "androidkeystore"],
        plist: &["keychain-access-groups"],
        perm: &[],
    },
];

/// One piece of evidence that a source is reachable in the code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// `import`, `selector`, `class`, `string`, `method` or `permission`.
    pub kind: String,
    pub text: String,
}

/// One source as found in an app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Found {
    pub id: String,
    pub title: String,
    pub group: String,
    pub what: String,
    pub risk: String,
    pub can_leave_device: bool,
    /// Declared by a plist usage key or an Android permission.
    pub declared: bool,
    /// The platform expects a declaration for this source (an Info.plist usage
    /// key or an Android permission exists for it).
    pub requires_declaration: bool,
    /// A name in the code matches this source.
    pub reachable: bool,
    /// Exact number of code items that matched (not capped by [`MAX_EVIDENCE`]).
    pub hits: usize,
    pub evidence: Vec<Evidence>,
}

impl Found {
    /// Reachable in code but not declared, where a declaration is expected —
    /// the notable case. Sources with no declaring key (battery, screen,
    /// device model) are never flagged this way.
    pub fn undeclared(&self) -> bool {
        self.reachable && !self.declared && self.requires_declaration
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub id: &'static str,
    pub title: &'static str,
}

pub const GROUPS: &[Group] = &[
    Group {
        id: "device-state",
        title: "Device state",
    },
    Group {
        id: "identity",
        title: "Identity",
    },
    Group {
        id: "sensors",
        title: "Sensors & signals",
    },
    Group {
        id: "personal-data",
        title: "Personal data",
    },
    Group {
        id: "app-context",
        title: "App & network context",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub source: String,
    pub app: String,
    pub platform: String,
    /// For a fair reading of the report.
    pub note: String,
    /// Sources declared (plist/permission) or reachable (names in code).
    pub sources: Vec<Found>,
    /// Ids reachable in code but not declared where one is expected.
    pub undeclared: Vec<String>,
    /// Ids declared but with no name in the code (dead capability).
    pub declared_unused: Vec<String>,
    pub notes: Vec<String>,
}

// ---- catalogue matching --------------------------------------------------

/// A lowercased corpus of the names an app keeps, gathered from all its code.
#[derive(Default)]
struct Corpus {
    platform: &'static str,
    app: String,
    info: Option<Plist>,
    imports: Vec<String>,
    selectors: Vec<String>,
    classes: Vec<String>,
    strings: Vec<String>,
    /// Android `class.method` (lowercased, dotted).
    methods: Vec<String>,
    /// Android permissions (short and full form).
    permissions: Vec<String>,
    /// The main image is encrypted on disk (FairPlay): names may be unreadable.
    encrypted: bool,
    notes: Vec<String>,
}

impl Corpus {
    /// Every match across the corpus, as evidence, capped at [`MAX_EVIDENCE`]
    /// samples. `hits` counts code names only (what makes a source
    /// *reachable*); a matching permission is evidence but not reachability.
    fn collect(&self, src: &Source, out: &mut Vec<Evidence>, hits: &mut usize) {
        let mut scan = |list: &'static [&'static str], hay: &[String], kind: &'static str| {
            if list.is_empty() {
                return;
            }
            for item in hay {
                if list.iter().any(|n| item.contains(n)) {
                    *hits += 1;
                    if out.len() < MAX_EVIDENCE && !out.iter().any(|e| e.text == *item) {
                        out.push(Evidence {
                            kind: kind.to_string(),
                            text: item.clone(),
                        });
                    }
                }
            }
        };
        let android = self.platform == "android";
        if android {
            scan(src.android, &self.methods, "method");
            scan(src.android, &self.strings, "string");
            for p in self.permissions.iter() {
                if src.perm.iter().any(|q| p.ends_with(q))
                    && out.len() < MAX_EVIDENCE
                    && !out.iter().any(|e| e.text == *p)
                {
                    out.push(Evidence {
                        kind: "permission".to_string(),
                        text: p.clone(),
                    });
                }
            }
        } else {
            scan(src.native, &self.imports, "import");
            scan(src.native, &self.selectors, "selector");
            scan(src.native, &self.classes, "class");
            scan(src.native, &self.strings, "string");
        }
    }

    /// The platform decides which declaration mechanism counts: an Android
    /// permission on Android, an Info.plist usage key everywhere else.
    fn declared(&self, src: &Source) -> bool {
        if self.platform == "android" {
            self.permissions
                .iter()
                .any(|p| src.perm.iter().any(|q| p.ends_with(q)))
        } else {
            self.info
                .as_ref()
                .is_some_and(|info| src.plist.iter().any(|k| info.get(k).is_some()))
        }
    }

    fn requires_declaration(&self, src: &Source) -> bool {
        if self.platform == "android" {
            !src.perm.is_empty()
        } else {
            !src.plist.is_empty()
        }
    }
}

fn analyze(c: &Corpus) -> Report {
    let mut sources = Vec::new();
    for src in CATALOG {
        let declared = c.declared(src);
        let mut evidence = Vec::new();
        let mut hits = 0usize;
        c.collect(src, &mut evidence, &mut hits);
        let reachable = hits > 0;
        if declared || reachable {
            sources.push(Found {
                id: src.id.to_string(),
                title: src.title.to_string(),
                group: src.group.to_string(),
                what: src.what.to_string(),
                risk: src.risk.to_string(),
                can_leave_device: src.can_leave_device,
                declared,
                requires_declaration: c.requires_declaration(src),
                reachable,
                hits,
                evidence,
            });
        }
    }
    // Reachable-and-undeclared first, then declared source count, then hits.
    sources.sort_by(|a, b| {
        b.undeclared()
            .cmp(&a.undeclared())
            .then(b.hits.cmp(&a.hits))
            .then(a.title.cmp(&b.title))
    });
    let undeclared: Vec<String> = sources
        .iter()
        .filter(|f| f.undeclared())
        .map(|f| f.id.clone())
        .collect();
    let declared_unused: Vec<String> = sources
        .iter()
        .filter(|f| f.declared && !f.reachable)
        .map(|f| f.id.clone())
        .collect();
    Report {
        source: String::new(),
        app: c.app.clone(),
        platform: c.platform.to_string(),
        note: "Evidence is by name: a name means the code can read the signal, not that it is switched on or sent anywhere. Use `drishti explain <addr>` on a listed function, or the attention map, to see what it is used for.".into(),
        sources,
        undeclared,
        declared_unused,
        notes: c.notes.clone(),
    }
}

// ---- gathering -----------------------------------------------------------

/// Normalise an imported symbol for matching: drop the leading underscore,
/// keep `OBJC_CLASS_$_X` as `X`, and lowercase.
fn norm_import(name: &str) -> String {
    let n = name.trim_start_matches('_');
    let n = n.strip_prefix("OBJC_CLASS_$_").unwrap_or(n);
    n.split('$').next().unwrap_or(n).to_ascii_lowercase()
}

fn section_strings(img: &drishti_loader::Image, sect: &str, mut f: impl FnMut(&str)) {
    let b = img.bytes();
    for s in &img.sections {
        if s.name.rsplit(',').next() != Some(sect) || s.file_size == 0 {
            continue;
        }
        let (o, n) = (s.file_offset as usize, s.file_size as usize);
        let Some(data) = b.get(o..o.saturating_add(n)) else {
            continue;
        };
        for part in data.split(|&c| c == 0) {
            if !part.is_empty()
                && let Ok(t) = std::str::from_utf8(part)
            {
                f(t);
            }
        }
    }
}

fn gather_native(blob: Arc<drishti_loader::Blob>, c: &mut Corpus) {
    let img = drishti_loader::load_image(blob.clone(), Some(drishti_model::Arch::Aarch64))
        .or_else(|_| drishti_loader::load_image(blob.clone(), None));
    let Ok(img) = img else {
        return;
    };
    if img.encrypted {
        c.encrypted = true;
    }
    for i in &img.imports {
        c.imports.push(norm_import(&i.name));
    }
    section_strings(&img, "__objc_methname", |t| {
        c.selectors.push(t.to_ascii_lowercase());
    });
    section_strings(&img, "__objc_classname", |t| {
        c.classes
            .push(drishti_loader::objc::swift_class_name(t).to_ascii_lowercase());
    });
    // The app's own string literals: event names, keys, URLs, and — often —
    // the selection of sensor or identifier APIs spelled out in text.
    for s in drishti_loader::strings(&blob, Some(&img), 6, MAX_STRINGS) {
        c.strings.push(s.value.to_ascii_lowercase());
    }
}

fn load_native_file(path: &Path, c: &mut Corpus) {
    if let Ok(blob) = drishti_loader::open(path) {
        gather_native(blob, c);
    }
}

/// A `.app` directory: the main executable plus its embedded frameworks.
fn load_dir(app: &Path, c: &mut Corpus) {
    let mac = app.join("Contents/Info.plist").is_file();
    let base = if mac {
        app.join("Contents")
    } else {
        app.to_path_buf()
    };
    c.platform = if mac { "macos" } else { "ios" };
    c.app = app
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Ok(bytes) = std::fs::read(base.join("Info.plist")) {
        c.info = Plist::parse(&bytes);
    }
    if let Some(exe) = crate::main_executable(app) {
        load_native_file(&exe, c);
    }
    let fw = base.join("Frameworks");
    if let Ok(rd) = std::fs::read_dir(&fw) {
        let mut items: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items.into_iter().take(MAX_FRAMEWORKS) {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.ends_with(".framework") {
                let stem = name.trim_end_matches(".framework");
                if let Some(bin) = [p.join(stem), p.join("Versions/Current").join(stem)]
                    .into_iter()
                    .find(|x| x.is_file())
                {
                    load_native_file(&bin, c);
                }
            } else if name.ends_with(".dylib") && p.is_file() {
                load_native_file(&p, c);
            }
        }
    }
}

fn zip_read<R: Read + std::io::Seek>(
    z: &mut zip::ZipArchive<R>,
    name: &str,
    cap: u64,
) -> Option<Vec<u8>> {
    let e = z.by_name(name).ok()?;
    if e.size() > cap {
        return None;
    }
    let mut v = Vec::with_capacity(e.size().min(cap) as usize);
    e.take(cap).read_to_end(&mut v).ok()?;
    Some(v)
}

const MAX_ENTRY: u64 = 1 << 31;

/// An `.ipa`: the main executable from inside the archive.
fn load_ipa(path: &Path, bytes: &[u8], c: &mut Corpus) -> Result<(), String> {
    c.platform = "ios";
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    let prefix = names
        .iter()
        .find_map(|n| {
            let i = n.find(".app/")?;
            n.starts_with("Payload/").then(|| n[..i + 5].to_string())
        })
        .ok_or("no Payload/*.app inside this archive")?;
    c.app = prefix
        .trim_start_matches("Payload/")
        .trim_end_matches(".app/")
        .to_string();
    if let Some(b) = zip_read(&mut z, &format!("{prefix}Info.plist"), 1 << 24) {
        c.info = Plist::parse(&b);
    }
    if let Some(exe) = c
        .info
        .as_ref()
        .and_then(|i| i.get_str("CFBundleExecutable"))
    {
        let rel = format!("{prefix}{exe}");
        if let Some(b) = zip_read(&mut z, &rel, MAX_ENTRY) {
            gather_native(Arc::new(drishti_loader::Blob::from_vec(b)), c);
        }
    }
    c.notes.push(format!(
        "Read from {}. The ipa executable is analysed from its bytes; embedded frameworks are not scanned.",
        path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
    ));
    Ok(())
}

/// An `.apk`/`.xapk`/`.apkm` bundle: manifest permissions + DEX code.
fn load_apk(bytes: &[u8], depth: u8, c: &mut Corpus) -> Result<(), String> {
    c.platform = "android";
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    if !names.iter().any(|n| n == "AndroidManifest.xml") {
        if depth == 0
            && let Some(base) = names
                .iter()
                .filter(|n| n.ends_with(".apk"))
                .max_by_key(|n| {
                    (
                        n.contains("base") as u8,
                        z.by_name(n).map(|e| e.size()).unwrap_or(0),
                    )
                })
                .cloned()
            && let Some(b) = zip_read(&mut z, &base, MAX_ENTRY)
        {
            let r = load_apk(&b, 1, c);
            c.notes.push(format!("Split-APK bundle: {base} was read."));
            return r;
        }
        return Err("no AndroidManifest.xml in this archive".into());
    }
    let manifest = zip_read(&mut z, "AndroidManifest.xml", 1 << 24)
        .and_then(|b| crate::axml::parse(&b))
        .unwrap_or_default();
    if let Some(root) = manifest.first()
        && let Some(pkg) = root.attr("package")
    {
        c.app = pkg.to_string();
    }
    for e in manifest
        .iter()
        .filter(|e| e.name == "uses-permission" || e.name == "uses-permission-sdk-23")
    {
        if let Some(p) = e.attr("name") {
            let short = p.rsplit('.').next().unwrap_or(p).to_string();
            c.permissions.push(short);
            c.permissions.push(p.to_string());
        }
    }
    let mut total = 0u64;
    for n in &names {
        if n.starts_with("classes") && n.ends_with(".dex") && !n.contains('/') {
            let size = z.by_name(n).map(|e| e.size()).unwrap_or(0);
            if total + size > (1u64 << 30) {
                continue;
            }
            total += size;
            if let Some(b) = zip_read(&mut z, n, MAX_ENTRY) {
                scan_dex(&b, c);
            }
        }
    }
    Ok(())
}

/// Pull method references and string literals out of one `.dex` and add them
/// to the corpus (a string often survives obfuscation when a name does not).
fn scan_dex(b: &[u8], c: &mut Corpus) {
    let scan = drishti_loader::dex::scan(b, &mut |_| true);
    for su in &scan.string_uses {
        c.strings.push(su.string.to_ascii_lowercase());
    }
    for (cls, m) in drishti_loader::dex::method_refs(b, &mut |_, _| true) {
        c.methods.push(format!(
            "{}.{}",
            cls.replace('/', ".").to_ascii_lowercase(),
            m.to_ascii_lowercase()
        ));
    }
}

/// Build the data-collection inventory for an app.
///
/// `path`: a `.app` folder, an `.ipa`, a `.apk`/`.xapk`/`.apkm`, a bare
/// Mach-O, or a `.dex`.
pub fn inventory(path: &Path) -> Result<Report, String> {
    let mut c = Corpus::default();
    if path.is_dir() {
        load_dir(path, &mut c);
    } else {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        use drishti_model::Format;
        match drishti_loader::detect(&bytes).format {
            Format::Apk | Format::Jar => load_apk(&bytes, 0, &mut c)?,
            Format::Ipa => load_ipa(path, &bytes, &mut c)?,
            Format::Zip => {
                let names: Vec<String> = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
                    .map(|z| z.file_names().flatten().map(|n| n.into_owned()).collect())
                    .unwrap_or_default();
                if names.iter().any(|n| n.starts_with("Payload/")) {
                    load_ipa(path, &bytes, &mut c)?;
                } else {
                    load_apk(&bytes, 0, &mut c)?;
                }
            }
            Format::Macho | Format::MachoFat => {
                c.platform = "unknown";
                c.app = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                gather_native(Arc::new(drishti_loader::Blob::from_vec(bytes)), &mut c);
            }
            Format::Dex => {
                c.platform = "android";
                c.app = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                scan_dex(&bytes, &mut c);
                c.notes.push(
                    "A bare .dex has no manifest, so declared permissions are not known.".into(),
                );
            }
            other => {
                return Err(format!(
                    "the data inventory reads apps and native code: .app, .ipa, .apk/.xapk, Mach-O, .dex (this is {other:?})"
                ));
            }
        }
    }
    if c.app.is_empty() {
        c.app = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    if c.encrypted {
        c.notes
            .push("The code is encrypted on disk (App Store binary): names may be missing, so a source could be reachable without appearing here.".into());
    }
    if c.imports.is_empty()
        && c.selectors.is_empty()
        && c.methods.is_empty()
        && c.strings.is_empty()
    {
        c.notes
            .push("No readable code names were found in this input.".into());
    }
    let mut r = analyze(&c);
    r.source = path.display().to_string();
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(
        platform: &'static str,
        sel: &[&str],
        strings: &[&str],
        methods: &[&str],
        perms: &[&str],
    ) -> Corpus {
        let mut c = Corpus {
            platform,
            app: "Test".into(),
            ..Default::default()
        };
        c.selectors = sel.iter().map(|s| s.to_ascii_lowercase()).collect();
        c.strings = strings.iter().map(|s| s.to_ascii_lowercase()).collect();
        c.methods = methods.iter().map(|s| s.to_ascii_lowercase()).collect();
        c.permissions = perms.iter().map(|s| s.to_string()).collect();
        c
    }

    #[test]
    fn battery_reachable_by_selector() {
        let c = corpus("ios", &["batteryLevel", "batteryState"], &[], &[], &[]);
        let r = analyze(&c);
        let f = r
            .sources
            .iter()
            .find(|s| s.id == "battery")
            .expect("battery");
        assert!(f.reachable);
        assert!(f.hits >= 2);
        assert!(f.evidence.iter().any(|e| e.kind == "selector"));
        // battery has no declaring key: never a "not declared" flag.
        assert!(!f.requires_declaration);
        assert!(!f.undeclared());
    }

    #[test]
    fn undeclared_location_is_flagged() {
        // Location APIs present, no NSLocation… key.
        let c = corpus(
            "ios",
            &["requestWhenInUseAuthorization", "startUpdatingLocation"],
            &[],
            &[],
            &[],
        );
        let r = analyze(&c);
        let f = r
            .sources
            .iter()
            .find(|s| s.id == "location")
            .expect("location");
        assert!(f.reachable && !f.declared && f.requires_declaration);
        assert!(r.undeclared.contains(&"location".to_string()));
    }

    #[test]
    fn declared_location_by_plist_is_not_flagged() {
        let xml = r#"<plist><dict>
            <key>NSLocationWhenInUseUsageDescription</key><string>to show nearby</string>
        </dict></plist>"#;
        let mut c = corpus("ios", &["startUpdatingLocation"], &[], &[], &[]);
        c.info = Plist::parse(xml.as_bytes());
        let r = analyze(&c);
        let f = r
            .sources
            .iter()
            .find(|s| s.id == "location")
            .expect("location");
        assert!(f.declared && f.reachable);
        assert!(r.undeclared.is_empty());
    }

    #[test]
    fn android_permission_declares_but_does_not_make_reachable() {
        let c = corpus("android", &[], &[], &[], &["READ_CONTACTS"]);
        let r = analyze(&c);
        let f = r
            .sources
            .iter()
            .find(|s| s.id == "contacts")
            .expect("contacts");
        assert!(f.declared && !f.reachable);
        assert!(r.declared_unused.contains(&"contacts".to_string()));
    }

    #[test]
    fn android_undeclared_by_method_ref() {
        let c = corpus(
            "android",
            &[],
            &[],
            &["android.location.LocationManager.requestLocationUpdates"],
            &[],
        );
        let r = analyze(&c);
        let f = r
            .sources
            .iter()
            .find(|s| s.id == "location")
            .expect("location");
        assert!(f.reachable && !f.declared && f.undeclared());
    }

    #[test]
    fn native_ignores_android_needles() {
        // A macOS app whose *strings* happen to contain an Android class name
        // must not be credited with an Android-only source.
        let c = corpus("macos", &[], &["batterymanager"], &[], &[]);
        let r = analyze(&c);
        assert!(
            r.sources.iter().all(|s| s.id != "battery"),
            "android needle matched on macOS"
        );
    }

    #[test]
    fn silent_corpus_yields_no_sources() {
        let c = corpus("ios", &[], &["com.example.hello"], &[], &[]);
        let r = analyze(&c);
        assert!(
            r.sources.is_empty(),
            "unexpected: {:?}",
            r.sources.iter().map(|s| s.id.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_catalog_entry_is_serializable_and_grouped() {
        let groups: Vec<&str> = GROUPS.iter().map(|g| g.id).collect();
        for s in CATALOG {
            assert!(
                groups.contains(&s.group),
                "{} has unknown group {}",
                s.id,
                s.group
            );
            assert!(!s.title.is_empty() && !s.what.is_empty() && !s.risk.is_empty());
            assert!(
                !s.native.is_empty()
                    || !s.android.is_empty()
                    || !s.plist.is_empty()
                    || !s.perm.is_empty(),
                "{} has no way to be detected",
                s.id
            );
        }
    }
}

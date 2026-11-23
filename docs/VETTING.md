# Drishti app vetting

A static security and privacy review of a mobile or desktop app — the
process organisations run before allowing an app on their devices
(NIST SP 800-163, "Vetting the Security of Mobile Applications").
Drishti reads the app's files; it never runs the app and needs no network.

## What it takes
`.app` folders (macOS, iOS), `.ipa`, bare Mach-O files, `.apk`, `.xapk`/`.apkm`,
or a folder containing any number of them.

## What it reports
Every finding has a stable id, a severity, the **OWASP MASVS v2** control it
relates to (statement quoted verbatim), the evidence that produced it and
how to fix it.

| Area | Apple (iOS/macOS) | Android |
|---|---|---|
| Network (MASVS-NETWORK) | App Transport Security off or exempted domains; plain-HTTP URLs; certificate pinning | cleartext traffic; ignoring TLS errors; custom trust managers; hostname verifiers; plain-HTTP URLs; pinning |
| Crypto (MASVS-CRYPTO) | MD5/SHA-1, `rand()`; hard-coded secrets | ECB/DES/RC4, MD5/SHA-1, `java.util.Random`; hard-coded secrets |
| Storage (MASVS-STORAGE) | file sharing | `allowBackup`, debug logging |
| Platform (MASVS-PLATFORM) | URL schemes, UIWebView, JavaScript bridges | exported components/providers, JavaScript interfaces, WebView file access |
| Code (MASVS-CODE) | minimum OS, PIE, stack canary, ARC, unbounded C string functions, component inventory | minimum SDK, component inventory |
| Resilience (MASVS-RESILIENCE) | signature, hardened runtime, debug entitlement, weakening entitlements, jailbreak/anti-debug checks | debuggable, signature, root detection / Play Integrity |
| Auth (MASVS-AUTH) | biometrics without Keychain access control | BiometricPrompt |
| Privacy (MASVS-PRIVACY) | privacy manifest vs required-reason APIs actually used, advertising ID without ATT, tracking SDKs, permissions with their stated reasons, sandbox | sensitive permissions, advertising ID, tracking SDKs |

Also: a **software bill of materials** (CycloneDX 1.5, schema-valid) with
versions and SHA-256 of embedded components and libraries recognised inside
the code, the servers the app references, and a 0–100 score with grade A–F.

## Evidence integrity
Each report records the input's SHA-256, the Drishti and rules versions,
the UTC time, and the SHA-256 of the report itself.
`drishti vet --verify report.json` proves a saved report was not edited
(exit 3 if it was).

## Policies (CI pipelines and device fleets)
```json
{
  "name": "Agency baseline",
  "fail_on": "high",
  "min_score": 70,
  "deny_findings": ["ATS-ARBITRARY-LOADS", "DEBUGGABLE", "CLEARTEXT"],
  "waive_findings": [],
  "deny_tracking_sdks": true,
  "deny_components": ["AppsFlyer"],
  "deny_permissions": ["READ_SMS", "ACCESS_BACKGROUND_LOCATION"],
  "deny_endpoints": [".example-adnetwork.com"]
}
```
`drishti vet app.ipa --policy agency.json` exits **2** when the app fails,
so a build or an approval workflow can stop on it. See
`docs/policies/government-baseline.json`.

## Use
```
drishti vet MyApp.ipa                      # readable report
drishti vet MyApp.ipa --md > review.md     # shareable Markdown
drishti vet ./apps --policy agency.json --out ./reviews   # whole fleet:
                                           # report.json, report.md, sbom.cdx.json per app
drishti sbom MyApp.apk -o sbom.cdx.json
drishti vet --verify reviews/MyApp/report.json
```
The same review is in the web UI ("Security review", with Markdown and SBOM
downloads and a policy checker) and in the MCP server (`vet_app`, `sbom`).

## Limits (stated in every report)
- Static review: a finding means the setting or code is present; a pass
  means the check found nothing wrong, not that the app is safe.
- App Store–encrypted iOS binaries limit code checks; use a decrypted copy.
- Known-vulnerability (CVE) matching of components needs an online feed and
  is not done offline yet.
- Android resources (network security config, layouts) are not read yet.

# StoreSeeker

A pre-submission guard for Android apps. Scan an Android project directory
(or an APK file) and catch the problems that get an app rejected from Google
Play — before the reviewer does. Prints a **BLOCKED / CLEAR** verdict with
the file and line for every finding, plus JSON and text report output.

> **100% original code — only the public concept was read; no code was copied.**
> Inspired by the *concept* of
> [app-store-compliance](https://github.com/mjmirza/app-store-compliance)
> by mjmirza (a pre-submission guard with a BLOCKED/CLEAR verdict, privacy
> manifest and Data Safety checks, and documented rejection patterns). No
> code, scripts, or pattern text were copied from that project — StoreSeeker
> was written from scratch in Python from the concept alone. This project is
> Cyber's own original work, released under the MIT License.

> **AUTHORIZED USE ONLY — only test systems you own or have written permission to test. The operator alone is responsible.**

## How it improves on the original

The original is a Bash pattern-matching guard. StoreSeeker is a real Python
static analyser:

- **Real manifest analysis** — parses `AndroidManifest.xml` with an XML
  parser and checks SDK floors, exported components, deep links, network
  security config, backup and debuggable flags, icon/label presence.
- **Declared-vs-used permissions** — flags dangerous permissions declared
  but never used in code, code that uses an API whose permission is missing,
  and Play-restricted permissions (`QUERY_ALL_PACKAGES`, SMS, call log).
- **Privacy / Data Safety** — requires a Data Safety declaration, checks it
  is non-empty and references a privacy policy, and cross-checks tracker
  SDKs against it.
- **Hardcoded secrets** — scans code and resources for AWS keys, Google API
  keys, bearer tokens, passwords, private-key material and webhook tokens,
  with file + line.
- **Tracker SDK detection** — 16 known tracker/ad SDKs by package prefix
  (Google Ads, Firebase, Meta, AppsFlyer, Amplitude, Mixpanel, …).
- **WebView risks** — `addJavascriptInterface`, JavaScript enabled, file
  access, universal file-URL access, plain-http loads.
- **APK mode** — triage-scan an `.apk` directly (zip inspection, manifest
  string analysis, `.dex` string scan, oversized entries).
- **Structured output** — text report for humans, `--format json` for CI,
  `--output` to write the report to a file. Exit code `0` = CLEAR,
  `1` = BLOCKED, `2` = usage error.

## Install

Python 3.8+ only — no dependencies, standard library only.

```bash
git clone https://github.com/CyberBoy50/StoreSeeker
cd StoreSeeker
```

## Usage

```bash
# Scan an Android project directory
python3 storeseeker.py /path/to/your/app

# Scan an APK file
python3 storeseeker.py app-release.apk

# JSON report (for CI) and a saved copy
python3 storeseeker.py /path/to/your/app --format json --output report.json
```

Example output (against the included test fixture):

```
StoreSeeker v1.0.0 — Android pre-submission guard
AUTHORIZED USE ONLY — only test systems you own or have written permission to test. ...

[CRITICAL] SS-003 targetSdkVersion is 33 (Play requires 34+)
  AndroidManifest.xml:9
  Google Play rejects new submissions and updates whose targetSdk is below the current floor.
  fix: Set targetSdkVersion to 35 in build.gradle / the manifest.

[CRITICAL] SS-009 App is debuggable (android:debuggable="true")
  ...

Summary: 15 CRITICAL, 16 WARNING, 3 INFO — 51 checks in the catalogue.
BLOCKED. A critical rejection risk was found — fix each [CRITICAL] line and scan again.
```

## Checks (51 in the catalogue, SS-001 – SS-051)

| Area | What is checked |
|---|---|
| Manifest | Missing/unparseable manifest, targetSdk/minSdk floors, debuggable, allowBackup without rules, cleartext traffic, legacy external storage, missing icon/label/round icon, no `<application>` |
| Components | Exported activity/service/receiver/provider without permission (launcher activity correctly exempted), components with intent-filters but no explicit `exported`, deep links without `autoVerify`, plain-http deep links |
| Network | Network security config missing, cleartext permitted, user-CA trust anchors |
| Permissions | Restricted permissions (QUERY_ALL_PACKAGES, SMS, call log), WRITE_EXTERNAL_STORAGE on modern targets, dangerous permissions declared but unused, APIs used without the permission, POST_NOTIFICATIONS missing on Android 13+ |
| Privacy | Missing/empty Data Safety declaration, no privacy-policy reference, tracker SDKs undeclared |
| Secrets | AWS keys, Google API keys, hardcoded passwords/tokens, private keys, webhook tokens |
| Trackers | 16 tracker/ad SDKs by package prefix |
| WebView | `addJavascriptInterface`, JavaScript enabled, file access, universal file-URL access, http loads |
| Code | Hardcoded http URLs, reflection / non-SDK interfaces, world-readable file modes |
| Build | compileSdk/targetSdk in Gradle, R8 minification off, missing build.gradle |
| Assets | Single files over 5 MB, total payload over 100 MB |
| APK | Unreadable APK, missing manifest, no `.dex`, oversized entries, Data Safety unverifiable from APK alone |

## Tests

```bash
python3 -m unittest test_storeseeker -v
# Ran 38 tests — OK (38 passed, 0 failed)
```

Tests run offline against a deliberately non-compliant sample Android
project in `fixture/sample-app/` (manifest, Gradle file, Kotlin activity,
network security config, and a 6 MB dummy asset) plus generated clean and
broken projects and synthetic APKs.

## What a scan cannot prove

A scan is not an approval. It cannot see runtime behaviour, the store
listing, screenshots, the demo account, or what a reviewer decides. The
Data Safety section must still match what the app actually does at runtime,
including every SDK.

## Remaining limits (honest)

- **Android only** — no iOS / IPA analysis (no Info.plist or privacy-manifest
  checks for Apple submissions).
- **Static only** — no dynamic testing: no runtime traffic capture, no
  behaviour of SDKs at runtime, no emulator run.
- **APK mode is a triage pass** — the APK manifest is binary XML, so APK
  scans work from readable strings plus the zip contents; the project-folder
  scan is the precise one.
- **Permission-usage detection is marker-based** — it looks for well-known
  API names in code; reflection, native code and generated code can hide
  real usage (or fake it).
- **No store-listing checks** — screenshots, descriptions, categories,
  pricing and the demo account are outside a code scan.
- **Regulatory deadlines are not tracked** — unlike the original playbook,
  there is no deadline calendar (EU AI Act, DSA, COPPA, age laws).

## License

MIT — see `LICENSE`. Copyright 2026 Jahanzaib Yousaf.

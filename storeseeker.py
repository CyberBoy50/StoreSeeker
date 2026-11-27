#!/usr/bin/env python3
"""StoreSeeker — pre-submission guard for Android apps.

Scans an Android project directory or an APK file for the kinds of problems
that get an app rejected from Google Play (and the Android-side problems
that mirror App Store review failures): dangerous manifest flags, declared
permissions that are never used, missing privacy / Data Safety declarations,
hardcoded secrets, known tracker SDKs, exported components with no
protection, cleartext traffic, WebView risks, deep-link mistakes and
oversized assets.

100% original code — only the public concept was read; no code was copied.
Concept inspiration: app-store-compliance by mjmirza
(https://github.com/mjmirza/app-store-compliance) — a pre-submission guard
that prints a BLOCKED/CLEAR verdict with file and line per finding.

AUTHORIZED USE ONLY — only test systems you own or have written permission
to test. The operator alone is responsible.
"""

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only test systems you own or have written "
    "permission to test. The operator alone is responsible."
)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# ---------------------------------------------------------------- findings

SEVERITY_ORDER = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}


@dataclass
class Finding:
    check_id: str
    severity: str  # CRITICAL | WARNING | INFO
    title: str
    detail: str
    fix: str
    path: str = ""
    line: int = 0

    def to_dict(self):
        return {
            "id": self.check_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
            "file": self.path,
            "line": self.line,
        }


# ---------------------------------------------------------------- knowledge

# Play policy: targetSdk must be recent. 34 is the floor the Play Console
# enforced for new submissions through 2025; 35 is the current target.
MIN_TARGET_SDK = 35
MIN_TARGET_SDK_WARN = 34

DANGEROUS_PERMISSIONS = {
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.CALL_PHONE",
    "android.permission.BODY_SENSORS",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.NEARBY_WIFI_DEVICES",
}

RESTRICTED_PERMISSIONS = {
    "android.permission.QUERY_ALL_PACKAGES": "Play restricts this to apps whose core function needs to see all installed packages.",
    "android.permission.READ_SMS": "SMS access is restricted to apps that are the user's default SMS handler.",
    "android.permission.RECEIVE_SMS": "SMS access is restricted to apps that are the user's default SMS handler.",
    "android.permission.SEND_SMS": "SMS access is restricted to apps that are the user's default SMS handler.",
    "android.permission.READ_CALL_LOG": "Call-log access is restricted to default dialer / caller-ID apps.",
    "android.permission.WRITE_CALL_LOG": "Call-log access is restricted to default dialer / caller-ID apps.",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "Accessibility services must genuinely help users with disabilities.",
}

# Permission -> code markers that suggest the permission is actually used.
PERMISSION_USAGE_MARKERS = {
    "android.permission.ACCESS_FINE_LOCATION": ["LocationManager", "FusedLocationProviderClient", "getLastLocation", "requestLocationUpdates", "ACCESS_FINE_LOCATION"],
    "android.permission.ACCESS_COARSE_LOCATION": ["LocationManager", "FusedLocationProviderClient", "getLastLocation", "requestLocationUpdates"],
    "android.permission.CAMERA": ["CameraManager", "CameraX", "ProcessCameraProvider", "takePicture", "ACTION_IMAGE_CAPTURE"],
    "android.permission.RECORD_AUDIO": ["MediaRecorder", "AudioRecord", "ACTION_SOUND_RECORDING", "setAudioSource"],
    "android.permission.READ_CONTACTS": ["ContactsContract", "ContentResolver", "query(ContactsContract"],
    "android.permission.READ_EXTERNAL_STORAGE": ["MediaStore", "getExternalStorage", "READ_EXTERNAL_STORAGE"],
    "android.permission.WRITE_EXTERNAL_STORAGE": ["getExternalStorage", "MediaStore", "WRITE_EXTERNAL_STORAGE"],
    "android.permission.READ_MEDIA_IMAGES": ["MediaStore.Images", "READ_MEDIA_IMAGES"],
    "android.permission.READ_MEDIA_VIDEO": ["MediaStore.Video", "READ_MEDIA_VIDEO"],
    "android.permission.READ_MEDIA_AUDIO": ["MediaStore.Audio", "READ_MEDIA_AUDIO"],
    "android.permission.BLUETOOTH_SCAN": ["BluetoothLeScanner", "startScan"],
    "android.permission.BLUETOOTH_CONNECT": ["BluetoothAdapter", "BluetoothDevice"],
    "android.permission.POST_NOTIFICATIONS": ["NotificationManager", "NotificationCompat", "createNotificationChannel"],
    "android.permission.CALL_PHONE": ["ACTION_CALL", "Intent.ACTION_CALL"],
    "android.permission.BODY_SENSORS": ["SensorManager", "TYPE_HEART_RATE"],
    "android.permission.NEARBY_WIFI_DEVICES": ["WifiManager", "startScan"],
}

# Tracker / ad SDK package prefixes. Presence means the Data Safety section
# must declare the data that SDK collects.
TRACKER_SDKS = {
    "com.google.android.gms.ads": "Google Mobile Ads",
    "com.google.firebase.analytics": "Firebase Analytics",
    "com.google.firebase.crashlytics": "Firebase Crashlytics",
    "com.facebook.sdk": "Meta (Facebook) SDK",
    "com.facebook.ads": "Meta Audience Network",
    "com.appsflyer": "AppsFlyer",
    "com.amplitude.api": "Amplitude",
    "com.mixpanel.android": "Mixpanel",
    "com.flurry.android": "Flurry",
    "com.adjust.sdk": "Adjust",
    "com.unity3d.ads": "Unity Ads",
    "com.ironsource": "ironSource",
    "com.applovin": "AppLovin",
    "io.branch.referral": "Branch",
    "com.segment.analytics": "Segment",
    "com.sensorsdata.analytics": "Sensors Data",
}

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Firebase / generic API key assignment", re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']")),
    ("Hardcoded password", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*[\"'][^\"']{6,}[\"']")),
    ("Hardcoded bearer token", re.compile(r"(?i)Bearer\s+[A-Za-z0-9_\-\.]{20,}")),
    ("Private key material", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Slack / webhook token", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("Generic secret assignment", re.compile(r"(?i)(secret|client_secret|access_token)\s*[:=]\s*[\"'][A-Za-z0-9_\-]{16,}[\"']")),
]

MAX_ASSET_BYTES = 5 * 1024 * 1024  # 5 MB per single asset file
MAX_TOTAL_BYTES_WARN = 100 * 1024 * 1024  # 100 MB project payload warning

CODE_EXTS = {".kt", ".java", ".xml", ".gradle", ".kts", ".json", ".properties", ".txt"}
SKIP_DIRS = {".git", "build", ".gradle", "node_modules", "__pycache__", ".idea"}


def _rel(base, path):
    try:
        return os.path.relpath(path, base)
    except ValueError:
        return path


def _find_line(text, needle, start=0):
    """1-based line number of the first occurrence of needle at/after start."""
    idx = text.find(needle, start)
    if idx < 0:
        return 0
    return text.count("\n", 0, idx) + 1


def _find_line_re(text, pattern):
    m = pattern.search(text)
    if not m:
        return 0
    return text.count("\n", 0, m.start()) + 1


# ---------------------------------------------------------------- scanning

@dataclass
class ScanContext:
    root: str
    findings: list = field(default_factory=list)
    manifest_path: str = ""
    manifest_text: str = ""
    manifest_root: object = None
    declared_permissions: list = field(default_factory=list)
    code_text: str = ""          # all code files concatenated (for usage checks)
    code_files: list = field(default_factory=list)  # (path, text)
    gradle_text: str = ""
    gradle_path: str = ""
    data_safety_found: bool = False
    data_safety_path: str = ""
    data_safety_text: str = ""

    def add(self, check_id, severity, title, detail, fix, path="", line=0):
        self.findings.append(Finding(check_id, severity, title, detail, fix, path, line))


def _collect_files(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            out.append(os.path.join(dirpath, name))
    return sorted(out)


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def load_project(root):
    """Collect manifest, gradle, data-safety and code text for a project dir."""
    ctx = ScanContext(root=root)
    files = _collect_files(root)
    for path in files:
        rel = _rel(root, path)
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        if name == "AndroidManifest.xml" and not ctx.manifest_path:
            ctx.manifest_path = path
            ctx.manifest_text = _read_text(path)
            try:
                ctx.manifest_root = ET.fromstring(ctx.manifest_text)
            except ET.ParseError:
                ctx.manifest_root = None
        elif name in ("build.gradle", "build.gradle.kts") and "app" in rel.replace(os.sep, "/"):
            ctx.gradle_path = path
            ctx.gradle_text = _read_text(path)
        elif name in ("data_safety.json", "data-safety.json", "privacy_manifest.json",
                      "DataSafety.json", "datasafety.json"):
            ctx.data_safety_found = True
            ctx.data_safety_path = path
            ctx.data_safety_text = _read_text(path)
        if ext in CODE_EXTS:
            text = _read_text(path)
            ctx.code_files.append((path, text))
            # The manifest itself must not count as "code using" a permission:
            # its own permission names would otherwise fake usage evidence.
            if name != "AndroidManifest.xml":
                ctx.code_text += "\n" + text
    return ctx


def _android_attr(elem, name):
    return elem.get(ANDROID_NS + name, "")


# ---------------------------------------------------------------- checks

def check_manifest_basics(ctx):
    if not ctx.manifest_path:
        ctx.add("SS-001", "CRITICAL", "No AndroidManifest.xml found",
                "No AndroidManifest.xml exists anywhere under the scanned folder.",
                "Add an AndroidManifest.xml at the app module root (app/src/main/).",
                _rel(ctx.root, ctx.root))
        return
    if ctx.manifest_root is None:
        ctx.add("SS-002", "CRITICAL", "AndroidManifest.xml is not valid XML",
                "The manifest could not be parsed; the build (and review) will fail.",
                "Fix the XML syntax error in AndroidManifest.xml.",
                _rel(ctx.root, ctx.manifest_path), 1)
        return
    root = ctx.manifest_root
    for perm in root.findall("uses-permission"):
        name = _android_attr(perm, "name")
        if name:
            ctx.declared_permissions.append(name)
    for perm in root.findall("uses-permission-sdk-23"):
        name = _android_attr(perm, "name")
        if name:
            ctx.declared_permissions.append(name)

    sdk = root.find("uses-sdk")
    if sdk is not None:
        target = _android_attr(sdk, "targetSdkVersion")
        min_sdk = _android_attr(sdk, "minSdkVersion")
        if target:
            try:
                tv = int(target)
                if tv < MIN_TARGET_SDK_WARN:
                    ctx.add("SS-003", "CRITICAL",
                            f"targetSdkVersion is {tv} (Play requires {MIN_TARGET_SDK_WARN}+)",
                            "Google Play rejects new submissions and updates whose targetSdk is below the current floor.",
                            f"Set targetSdkVersion to {MIN_TARGET_SDK} in build.gradle / the manifest.",
                            _rel(ctx.root, ctx.manifest_path),
                            _find_line(ctx.manifest_text, "targetSdkVersion"))
                elif tv < MIN_TARGET_SDK:
                    ctx.add("SS-004", "WARNING",
                            f"targetSdkVersion is {tv}, current target is {MIN_TARGET_SDK}",
                            "Not yet a rejection, but the next Play target-SDK deadline will make it one.",
                            f"Raise targetSdkVersion to {MIN_TARGET_SDK} and re-test.",
                            _rel(ctx.root, ctx.manifest_path),
                            _find_line(ctx.manifest_text, "targetSdkVersion"))
            except ValueError:
                ctx.add("SS-005", "WARNING", "targetSdkVersion is not a number",
                        f"targetSdkVersion={target!r} could not be read as an integer.",
                        "Set targetSdkVersion to a plain integer (e.g. 35).",
                        _rel(ctx.root, ctx.manifest_path),
                        _find_line(ctx.manifest_text, "targetSdkVersion"))
        if min_sdk:
            try:
                if int(min_sdk) < 21:
                    ctx.add("SS-006", "WARNING",
                            f"minSdkVersion is {min_sdk} (very old devices)",
                            "Supporting API < 21 increases test surface and can surface legacy-policy findings.",
                            "Raise minSdkVersion to 21 or higher unless you genuinely need older devices.",
                            _rel(ctx.root, ctx.manifest_path),
                            _find_line(ctx.manifest_text, "minSdkVersion"))
            except ValueError:
                pass
    else:
        ctx.add("SS-007", "WARNING", "No <uses-sdk> element in the manifest",
                "targetSdk/minSdk are normally declared in build.gradle; the manifest carries no SDK floor at all.",
                "Declare minSdk and targetSdk in the app build.gradle.",
                _rel(ctx.root, ctx.manifest_path), 1)

    app = root.find("application")
    if app is None:
        ctx.add("SS-008", "CRITICAL", "No <application> element in the manifest",
                "An app without an <application> block cannot run.",
                "Add an <application> element to AndroidManifest.xml.",
                _rel(ctx.root, ctx.manifest_path), 1)
        return

    if _android_attr(app, "debuggable") == "true":
        ctx.add("SS-009", "CRITICAL", "App is debuggable (android:debuggable=\"true\")",
                "A debuggable release build exposes the app to debugging on any device; Play rejects it.",
                "Remove android:debuggable or set it to \"false\" for release builds.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "debuggable"))
    if _android_attr(app, "allowBackup") == "true":
        rules = _android_attr(app, "fullBackupContent")
        if not rules:
            ctx.add("SS-010", "WARNING", "allowBackup is true with no backup rules",
                    "User data (including tokens) can be backed up and restored onto another device.",
                    "Set android:fullBackupContent to a rules file excluding sensitive data, or set allowBackup to \"false\".",
                    _rel(ctx.root, ctx.manifest_path),
                    _find_line(ctx.manifest_text, "allowBackup"))
    if _android_attr(app, "usesCleartextTraffic") == "true":
        ctx.add("SS-011", "CRITICAL", "Cleartext traffic allowed (usesCleartextTraffic=\"true\")",
                "HTTP traffic is permitted; Play flags cleartext traffic and reviewers treat it as a data-safety risk.",
                "Remove usesCleartextTraffic or set it to \"false\" and serve everything over HTTPS.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "usesCleartextTraffic"))
    if _android_attr(app, "requestLegacyExternalStorage") == "true":
        ctx.add("SS-012", "CRITICAL", "requestLegacyExternalStorage is true",
                "Legacy external storage is ignored on modern Android and Play treats the flag as a scoped-storage violation.",
                "Remove requestLegacyExternalStorage and use scoped storage / MediaStore.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "requestLegacyExternalStorage"))
    if not _android_attr(app, "icon"):
        ctx.add("SS-013", "WARNING", "No app icon declared (android:icon missing)",
                "The store listing and launcher show a default icon; reviewers flag a missing icon as an unfinished app.",
                "Set android:icon (and android:roundIcon) to a real launcher icon.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "<application"))
    if not _android_attr(app, "label"):
        ctx.add("SS-014", "WARNING", "No app label declared (android:label missing)",
                "The app has no display name; the store listing looks unfinished.",
                "Set android:label to the app's display name.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "<application"))
    if not _android_attr(app, "roundIcon"):
        ctx.add("SS-015", "INFO", "No round icon declared (android:roundIcon missing)",
                "Round-icon launchers fall back to the square icon.",
                "Add android:roundIcon alongside android:icon.",
                _rel(ctx.root, ctx.manifest_path),
                _find_line(ctx.manifest_text, "<application"))

    # Exported components without protection.
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for elem in app.findall(tag):
            name = _android_attr(elem, "name") or tag
            exported = _android_attr(elem, "exported")
            has_filter = elem.find("intent-filter") is not None
            permission = _android_attr(elem, "permission")
            if exported == "true" and not permission:
                # The launcher activity must be exported — that is not a risk.
                is_launcher = False
                if tag in ("activity", "activity-alias"):
                    for filt in elem.findall("intent-filter"):
                        acts = {_android_attr(a, "name") for a in filt.findall("action")}
                        cats = {_android_attr(c, "name") for c in filt.findall("category")}
                        if ("android.intent.action.MAIN" in acts
                                and "android.intent.category.LAUNCHER" in cats):
                            is_launcher = True
                if not is_launcher:
                    ctx.add("SS-016", "CRITICAL",
                            f"Exported {tag} '{name}' has no permission protection",
                            "Any other app on the device can start or bind to this component.",
                            f"Add android:permission to the {tag}, or set android:exported=\"false\" if nothing external needs it.",
                            _rel(ctx.root, ctx.manifest_path),
                            _find_line(ctx.manifest_text, name))
            elif exported == "" and has_filter and not permission:
                ctx.add("SS-017", "WARNING",
                        f"{tag} '{name}' has an intent-filter but no explicit android:exported",
                        "Components with intent-filters default to exported; the intent must be explicit on targetSdk 31+.",
                        f"Set android:exported explicitly on '{name}'.",
                        _rel(ctx.root, ctx.manifest_path),
                        _find_line(ctx.manifest_text, name))

    # Deep links.
    for elem in app.findall(".//intent-filter"):
        actions = [ _android_attr(a, "name") for a in elem.findall("action") ]
        cats = [ _android_attr(c, "name") for c in elem.findall("category") ]
        datas = elem.findall("data")
        if "android.intent.action.VIEW" in actions and "android.intent.category.BROWSABLE" in cats and datas:
            parent = None
            for tag in ("activity", "activity-alias"):
                for cand in app.findall(tag):
                    if elem in list(cand.iter("intent-filter")):
                        parent = cand
            auto = _android_attr(elem, "autoVerify") if False else ""
            # autoVerify lives on the intent-filter element itself.
            auto = elem.get(ANDROID_NS + "autoVerify", "")
            schemes = [d.get(ANDROID_NS + "scheme", "") for d in datas]
            if auto != "true" and ("https" in schemes or "http" in schemes):
                ctx.add("SS-018", "WARNING",
                        "Deep link uses http/https without autoVerify",
                        "Without android:autoVerify=\"true\" plus an assetlinks.json file, links open a chooser instead of the app.",
                        "Add android:autoVerify=\"true\" to the intent-filter and host assetlinks.json on the domain.",
                        _rel(ctx.root, ctx.manifest_path),
                        _find_line(ctx.manifest_text, "android.intent.action.VIEW"))
            if "http" in schemes:
                ctx.add("SS-019", "WARNING",
                        "Deep link accepts plain http:// URLs",
                        "An http deep link can be hijacked on the network before it reaches the app.",
                        "Accept only https (and your custom scheme) in deep-link intent-filters.",
                        _rel(ctx.root, ctx.manifest_path),
                        _find_line(ctx.manifest_text, "android:scheme=\"http\""))

    # Network security config reference.
    net_cfg = _android_attr(app, "networkSecurityConfig")
    if net_cfg:
        cfg_name = net_cfg.split("/")[-1] + ".xml"
        cfg_path = None
        for path, _ in ctx.code_files:
            if os.path.basename(path) == cfg_name:
                cfg_path = path
                break
        if cfg_path is None:
            ctx.add("SS-020", "WARNING", "networkSecurityConfig file is missing",
                    f"The manifest references {net_cfg} but no such file was found in the project.",
                    "Add the referenced network security config file, or remove the reference.",
                    _rel(ctx.root, ctx.manifest_path),
                    _find_line(ctx.manifest_text, "networkSecurityConfig"))
        else:
            cfg_text = _read_text(cfg_path)
            if re.search(r"cleartextTrafficPermitted\s*=\s*\"true\"", cfg_text):
                ctx.add("SS-021", "CRITICAL", "Network security config permits cleartext traffic",
                        "A domain (or the base config) allows cleartextTrafficPermitted=\"true\".",
                        "Remove the cleartext exception or scope it to a local test domain only.",
                        _rel(ctx.root, cfg_path),
                        _find_line(cfg_text, "cleartextTrafficPermitted"))
            if "<trust-anchors" in cfg_text and "user" in cfg_text:
                ctx.add("SS-022", "WARNING", "Network security config trusts user-installed certificates",
                        "Trusting user CAs makes TLS interception trivial on a device with a user cert installed.",
                        "Remove user trust-anchors from release builds.",
                        _rel(ctx.root, cfg_path),
                        _find_line(cfg_text, "trust-anchors"))


def check_permissions(ctx):
    for perm in ctx.declared_permissions:
        if perm in RESTRICTED_PERMISSIONS:
            ctx.add("SS-023", "CRITICAL",
                    f"Restricted permission declared: {perm}",
                    RESTRICTED_PERMISSIONS[perm],
                    "Remove the permission, or complete the Play Console declaration and prove the core use case.",
                    _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "",
                    _find_line(ctx.manifest_text, perm) if ctx.manifest_text else 0)
        if perm == "android.permission.WRITE_EXTERNAL_STORAGE":
            ctx.add("SS-024", "CRITICAL",
                    "WRITE_EXTERNAL_STORAGE declared on a modern target",
                    "Scoped storage replaced broad external-storage access; Play rejects this on targetSdk 30+.",
                    "Remove the permission and use MediaStore / the Storage Access Framework.",
                    _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "",
                    _find_line(ctx.manifest_text, perm) if ctx.manifest_text else 0)
        markers = PERMISSION_USAGE_MARKERS.get(perm)
        if markers and perm in DANGEROUS_PERMISSIONS:
            used = any(m in ctx.code_text for m in markers)
            if not used:
                ctx.add("SS-025", "WARNING",
                        f"Dangerous permission declared but never used in code: {perm}",
                        "Reviewers (and the Data Safety form) ask why a permission exists; an unused dangerous permission is a rejection risk.",
                        f"Remove {perm} from the manifest, or use it and justify it in the Data Safety section.",
                        _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "",
                        _find_line(ctx.manifest_text, perm) if ctx.manifest_text else 0)
    # Used-but-undeclared: code references an API whose permission is missing.
    for perm, markers in PERMISSION_USAGE_MARKERS.items():
        if perm in ctx.declared_permissions:
            continue
        strong = [m for m in markers if m not in ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
                                                  "ACCESS_FINE_LOCATION", "READ_MEDIA_IMAGES")]
        if any(m in ctx.code_text for m in strong):
            ctx.add("SS-026", "CRITICAL",
                    f"Code uses {perm} APIs but the permission is not declared",
                    "The feature will crash or silently fail at runtime, which reviewers catch on first run.",
                    f"Declare {perm} in AndroidManifest.xml (and request it at runtime).",
                    _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "",
                    0)
    if "android.permission.POST_NOTIFICATIONS" not in ctx.declared_permissions:
        if "NotificationManager" in ctx.code_text or "NotificationCompat" in ctx.code_text:
            ctx.add("SS-027", "WARNING",
                    "Notifications used but POST_NOTIFICATIONS not declared",
                    "On Android 13+ notifications need the runtime POST_NOTIFICATIONS permission.",
                    "Declare POST_NOTIFICATIONS and request it at runtime before posting.",
                    _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "", 0)


def check_privacy_and_data_safety(ctx):
    if not ctx.data_safety_found:
        ctx.add("SS-028", "CRITICAL", "No Data Safety declaration found",
                "Google Play requires a Data Safety section; no data_safety.json / privacy manifest was found in the project.",
                "Create the Data Safety declaration (data_safety.json or the Play Console form) listing every data type collected, shared, and why.",
                _rel(ctx.root, ctx.root))
    else:
        text = ctx.data_safety_text
        try:
            data = json.loads(text)
            blob = json.dumps(data).lower()
        except (ValueError, TypeError):
            blob = text.lower()
            data = None
        missing = [k for k in ("collect", "share") if k not in blob and "data" not in blob]
        if data is not None and not data:
            ctx.add("SS-029", "WARNING", "Data Safety declaration is empty",
                    "An empty declaration claims the app collects nothing; any tracker or permission contradicts that.",
                    "Fill in every collected/shared data type honestly.",
                    _rel(ctx.root, ctx.data_safety_path), 1)
        if "privacy" not in blob and "policy" not in blob:
            ctx.add("SS-030", "WARNING", "Data Safety declaration has no privacy-policy reference",
                    "Play requires a privacy-policy URL for apps that collect data.",
                    "Add the privacy-policy URL to the declaration and to the store listing.",
                    _rel(ctx.root, ctx.data_safety_path), 1)
    # Privacy policy URL in manifest meta-data.
    if ctx.manifest_text and "privacy" not in ctx.manifest_text.lower():
        ctx.add("SS-031", "INFO", "No privacy-policy reference in the manifest",
                "No meta-data or string points at a privacy policy; reviewers look for one when data is collected.",
                "Add a privacy-policy URL to the store listing and link it in-app.",
                _rel(ctx.root, ctx.manifest_path) if ctx.manifest_path else "", 0)


def check_secrets(ctx):
    seen = set()
    for path, text in ctx.code_files:
        rel = _rel(ctx.root, path)
        if os.path.basename(path) in ("data_safety.json", "datasafety.json"):
            continue
        for label, pattern in SECRET_PATTERNS:
            for m in pattern.finditer(text):
                key = (label, rel, m.group(0)[:24])
                if key in seen:
                    continue
                seen.add(key)
                line = text.count("\n", 0, m.start()) + 1
                ctx.add("SS-032", "CRITICAL", f"Hardcoded secret: {label}",
                        f"Possible secret material found in {rel} (value truncated in this report).",
                        "Move the secret to a secure store (e.g. Gradle properties outside git, or a secrets manager) and rotate the exposed value.",
                        rel, line)


def check_trackers(ctx):
    found = {}
    for path, text in ctx.code_files:
        rel = _rel(ctx.root, path)
        for prefix, name in TRACKER_SDKS.items():
            if prefix in text and prefix not in found:
                found[prefix] = (name, rel, _find_line(text, prefix))
    for prefix, (name, rel, line) in sorted(found.items()):
        detail = f"{name} ({prefix}) is referenced. Its data collection must be declared in the Data Safety section."
        if not ctx.data_safety_found:
            ctx.add("SS-033", "WARNING", f"Tracker SDK present: {name}",
                    detail + " No Data Safety declaration was found at all, so this collection is currently undeclared.",
                    "Declare the SDK's data collection in the Data Safety section, or remove the SDK.",
                    rel, line)
        else:
            ctx.add("SS-034", "INFO", f"Tracker SDK present: {name}",
                    detail,
                    "Confirm the SDK's data types appear in the Data Safety declaration.",
                    rel, line)


def check_webview(ctx):
    for path, text in ctx.code_files:
        rel = _rel(ctx.root, path)
        if "WebView" not in text and "setJavaScriptEnabled" not in text:
            continue
        if "addJavascriptInterface" in text:
            ctx.add("SS-035", "CRITICAL", "WebView exposes a JavaScript interface (addJavascriptInterface)",
                    "Exposed Java objects are callable from any page the WebView loads — a classic injection path.",
                    "Remove addJavascriptInterface, or expose only a minimal @JavascriptInterface on trusted HTTPS origins.",
                    rel, _find_line(text, "addJavascriptInterface"))
        if re.search(r"setJavaScriptEnabled\s*\(\s*true\s*\)", text):
            ctx.add("SS-036", "WARNING", "WebView has JavaScript enabled",
                    "JavaScript in a WebView widens the attack surface; combined with file access or http content it is a rejection risk.",
                    "Enable JavaScript only when needed, load only trusted HTTPS content, and disable file access.",
                    rel, _find_line(text, "setJavaScriptEnabled"))
        if re.search(r"setAllowFileAccess\s*\(\s*true\s*\)", text):
            ctx.add("SS-037", "WARNING", "WebView allows file access (setAllowFileAccess(true))",
                    "A page in the WebView can read local files through file:// URLs.",
                    "Set setAllowFileAccess(false) and setAllowFileAccessFromFileURLs(false).",
                    rel, _find_line(text, "setAllowFileAccess"))
        if re.search(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)", text):
            ctx.add("SS-038", "CRITICAL", "WebView allows universal access from file URLs",
                    "Any local file can reach any origin — effectively disabling the same-origin policy.",
                    "Set setAllowUniversalAccessFromFileURLs(false).",
                    rel, _find_line(text, "setAllowUniversalAccessFromFileURLs"))
        for m in re.finditer(r"loadUrl\s*\(\s*\"(http://[^\"]+)\"", text):
            ctx.add("SS-039", "WARNING", "WebView loads a plain http:// URL",
                    f"WebView loads {m.group(1)[:80]} over cleartext.",
                    "Load the page over HTTPS instead.",
                    rel, text.count("\n", 0, m.start()) + 1)


def check_code_risks(ctx):
    for path, text in ctx.code_files:
        rel = _rel(ctx.root, path)
        for m in re.finditer(r"\"(http://[^\"]+)\"", text):
            if "schemas.android.com" in m.group(1) or "w3.org" in m.group(1):
                continue
            ctx.add("SS-040", "INFO", "Hardcoded http:// URL in code",
                    f"{m.group(1)[:100]} is fetched over cleartext.",
                    "Switch the endpoint to HTTPS.",
                    rel, text.count("\n", 0, m.start()) + 1)
            break  # one finding per file keeps the report readable
        if re.search(r"\bClass\.forName\s*\(", text) or re.search(r"\bgetDeclaredMethod\s*\(", text):
            ctx.add("SS-041", "WARNING", "Reflection used (Class.forName / getDeclaredMethod)",
                    "Reflection can reach non-SDK interfaces that Play's hidden-API checks flag.",
                    "Replace reflection with a public API, or document the exact non-SDK use.",
                    rel, _find_line_re(text, re.compile(r"Class\.forName|getDeclaredMethod")))
        if re.search(r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE", text):
            ctx.add("SS-042", "CRITICAL", "World-readable / world-writable file mode used",
                    "MODE_WORLD_READABLE/WRITEABLE exposes the app's files to every other app.",
                    "Use MODE_PRIVATE.",
                    rel, _find_line_re(text, re.compile(r"MODE_WORLD_(READABLE|WRITEABLE)")))


def check_gradle(ctx):
    if not ctx.gradle_text:
        ctx.add("SS-043", "INFO", "No app build.gradle found",
                "SDK versions and release settings could not be verified from Gradle.",
                "Keep minSdk/targetSdk/compileSdk in app/build.gradle.",
                _rel(ctx.root, ctx.root))
        return
    rel = _rel(ctx.root, ctx.gradle_path)
    m = re.search(r"compileSdk\s+(\d+)", ctx.gradle_text)
    if m and int(m.group(1)) < MIN_TARGET_SDK:
        ctx.add("SS-044", "WARNING", f"compileSdk is {m.group(1)} (current is {MIN_TARGET_SDK})",
                "An old compileSdk hides newer lint and policy checks.",
                f"Raise compileSdk to {MIN_TARGET_SDK}.",
                rel, _find_line(ctx.gradle_text, "compileSdk"))
    if re.search(r"minifyEnabled\s+false", ctx.gradle_text):
        ctx.add("SS-045", "WARNING", "R8/ProGuard minification is off in a release build (minifyEnabled false)",
                "Unminified release builds ship debug symbols and dead code, and miss R8's checks.",
                "Set minifyEnabled true for release builds.",
                rel, _find_line(ctx.gradle_text, "minifyEnabled"))
    if re.search(r"targetSdk\s+(\d+)", ctx.gradle_text):
        tv = int(re.search(r"targetSdk\s+(\d+)", ctx.gradle_text).group(1))
        if tv < MIN_TARGET_SDK_WARN:
            ctx.add("SS-046", "CRITICAL", f"Gradle targetSdk is {tv} (Play requires {MIN_TARGET_SDK_WARN}+)",
                    "Google Play rejects submissions below the current target-SDK floor.",
                    f"Set targetSdk to {MIN_TARGET_SDK} in app/build.gradle.",
                    rel, _find_line(ctx.gradle_text, "targetSdk"))


def check_assets(ctx):
    total = 0
    for dirpath, dirnames, filenames in os.walk(ctx.root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            total += size
            if size > MAX_ASSET_BYTES:
                ctx.add("SS-047", "WARNING",
                        f"Oversized asset: {name} is {size / 1048576:.1f} MB",
                        "Single assets over 5 MB bloat the APK/AAB and can trip Play's size guidance.",
                        "Compress or split the asset, or serve it from a CDN / Play Asset Delivery.",
                        _rel(ctx.root, path), 0)
    if total > MAX_TOTAL_BYTES_WARN:
        ctx.add("SS-048", "INFO", f"Project payload is {total / 1048576:.0f} MB",
                "Large payloads slow installs and hurt conversion on the store listing.",
                "Move large media to Play Asset Delivery or a CDN.",
                _rel(ctx.root, ctx.root))


def run_project_checks(ctx):
    check_manifest_basics(ctx)
    check_permissions(ctx)
    check_privacy_and_data_safety(ctx)
    check_secrets(ctx)
    check_trackers(ctx)
    check_webview(ctx)
    check_code_risks(ctx)
    check_gradle(ctx)
    check_assets(ctx)
    return ctx


# ---------------------------------------------------------------- APK mode

def scan_apk(path):
    """Heuristic APK scan: an APK's manifest is binary XML, so this mode
    works from the raw bytes (permission names and flags are readable as
    strings) plus the text files inside the zip. It is a triage pass, not
    a full manifest parse — see the report's remaining-limits section."""
    ctx = ScanContext(root=path)
    findings_root = path
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        ctx.add("SS-050", "CRITICAL", "APK is not a readable zip archive",
                f"Could not open {path}: {exc}",
                "Supply a valid APK file built by Gradle.",
                os.path.basename(path))
        return ctx
    names = zf.namelist()
    ctx.manifest_path = path
    blob = b""
    try:
        blob = zf.read("AndroidManifest.xml")
    except KeyError:
        ctx.add("SS-001", "CRITICAL", "No AndroidManifest.xml inside the APK",
                "The APK contains no AndroidManifest.xml entry.",
                "Rebuild the APK with Gradle.",
                os.path.basename(path))
    text = blob.decode("utf-8", errors="ignore")
    ctx.manifest_text = text
    ctx.code_text = text
    for perm in re.findall(r"android\.permission\.[A-Z_]+", text):
        if perm not in ctx.declared_permissions:
            ctx.declared_permissions.append(perm)
    # Reuse the permission checks that only need declared names + code text.
    dex_text = ""
    for name in names:
        if name.endswith(".dex"):
            try:
                dex_text += zf.read(name).decode("utf-8", errors="ignore")
            except (KeyError, OSError):
                pass
    ctx.code_text = text + "\n" + dex_text
    ctx.code_files = [(path, ctx.code_text)]
    check_permissions(ctx)
    check_secrets(ctx)
    check_trackers(ctx)
    # Binary-manifest string flags.
    if "debuggable" in text.lower():
        ctx.add("SS-009", "CRITICAL", "APK manifest mentions debuggable",
                "The string 'debuggable' appears in the APK manifest bytes; verify the release build is not debuggable.",
                "Rebuild with debuggable false and re-scan the project folder for a precise result.",
                os.path.basename(path))
    if "usesCleartextTraffic" in text:
        ctx.add("SS-011", "WARNING", "APK manifest mentions usesCleartextTraffic",
                "Cleartext traffic may be enabled; confirm in the project manifest.",
                "Set usesCleartextTraffic to false and re-scan the project folder.",
                os.path.basename(path))
    if "AndroidManifest.xml" not in names:
        pass
    for name in names:
        try:
            size = zf.getinfo(name).file_size
        except KeyError:
            continue
        if size > MAX_ASSET_BYTES:
            ctx.add("SS-047", "WARNING", f"Oversized APK entry: {name} is {size / 1048576:.1f} MB",
                    "A single entry over 5 MB bloats the install.",
                    "Compress or split the asset, or use Play Asset Delivery.",
                    os.path.basename(path))
    if not any(n.endswith(".dex") for n in names):
        ctx.add("SS-051", "WARNING", "APK contains no .dex files",
                "No compiled code was found inside the APK.",
                "Rebuild the APK; a valid APK always contains classes.dex.",
                os.path.basename(path))
    # Data Safety cannot be verified from an APK alone.
    ctx.add("SS-028", "WARNING", "Data Safety cannot be verified from an APK alone",
            "The Data Safety declaration lives in Play Console / the project, not inside the APK.",
            "Scan the project folder as well, or confirm the Data Safety section in Play Console.",
            os.path.basename(path))
    return ctx


# ---------------------------------------------------------------- reporting

def verdict(findings):
    return "BLOCKED" if any(f.severity == "CRITICAL" for f in findings) else "CLEAR"


def render_text(ctx, target):
    lines = []
    lines.append("StoreSeeker v%s — Android pre-submission guard" % __version__)
    lines.append(DISCLAIMER)
    lines.append("Target: %s" % target)
    lines.append("")
    ordered = sorted(ctx.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id))
    counts = {"CRITICAL": 0, "WARNING": 0, "INFO": 0}
    for f in ctx.findings:
        counts[f.severity] += 1
    if not ordered:
        lines.append("No findings.")
    for f in ordered:
        loc = f"{f.path}:{f.line}" if f.path else "(no file)"
        lines.append(f"[{f.severity}] {f.check_id} {f.title}")
        lines.append(f"  {loc}")
        lines.append(f"  {f.detail}")
        lines.append(f"  fix: {f.fix}")
        lines.append("")
    lines.append("Summary: %d CRITICAL, %d WARNING, %d INFO — %d checks in the catalogue."
                 % (counts["CRITICAL"], counts["WARNING"], counts["INFO"], len(CHECK_IDS)))
    v = verdict(ctx.findings)
    if v == "BLOCKED":
        lines.append("BLOCKED. A critical rejection risk was found — fix each [CRITICAL] line and scan again.")
    else:
        lines.append("CLEAR. No critical risk found in this scan. Not an approval — the reviewer still checks what a scan cannot see.")
    return "\n".join(lines)


CHECK_IDS = [f"SS-{i:03d}" for i in range(1, 52)]


def build_report(ctx, target):
    return {
        "tool": "StoreSeeker",
        "version": __version__,
        "disclaimer": DISCLAIMER,
        "target": target,
        "verdict": verdict(ctx.findings),
        "summary": {
            "critical": sum(1 for f in ctx.findings if f.severity == "CRITICAL"),
            "warning": sum(1 for f in ctx.findings if f.severity == "WARNING"),
            "info": sum(1 for f in ctx.findings if f.severity == "INFO"),
            "total": len(ctx.findings),
        },
        "findings": [f.to_dict() for f in sorted(ctx.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id))],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="StoreSeeker — Android pre-submission guard. Prints BLOCKED/CLEAR with file + line per finding.")
    parser.add_argument("target", help="Android project directory or .apk file to scan")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Report format (default: text)")
    parser.add_argument("--output", help="Write the report to this file as well as stdout")
    parser.add_argument("--version", action="version", version="StoreSeeker " + __version__)
    args = parser.parse_args(argv)

    # Banner goes to stderr so --format json stays parseable on stdout.
    print("StoreSeeker v%s" % __version__, file=sys.stderr)
    print(DISCLAIMER, file=sys.stderr)
    print("", file=sys.stderr)

    target = args.target
    if os.path.isfile(target) and target.lower().endswith(".apk"):
        ctx = scan_apk(target)
    elif os.path.isdir(target):
        ctx = load_project(target)
        run_project_checks(ctx)
    else:
        print(f"error: no Android project directory or .apk file at {target}", file=sys.stderr)
        return 2

    if args.format == "json":
        out = json.dumps(build_report(ctx, target), indent=2)
    else:
        out = render_text(ctx, target)
    print(out)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out if out.endswith("\n") else out + "\n")
        print(f"\nReport written to {args.output}")
    return 1 if verdict(ctx.findings) == "BLOCKED" else 0


if __name__ == "__main__":
    sys.exit(main())

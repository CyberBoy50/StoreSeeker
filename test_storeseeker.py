#!/usr/bin/env python3
"""Tests for StoreSeeker. Run: python -m unittest test_storeseeker -v"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import storeseeker as ss

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixture", "sample-app")

CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.clean">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <application
        android:icon="@mipmap/ic_launcher"
        android:roundIcon="@mipmap/ic_launcher_round"
        android:label="Clean App"
        android:allowBackup="false"
        android:usesCleartextTraffic="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"""

CLEAN_GRADLE = """
android {
    compileSdk 35
    defaultConfig { minSdk 24 targetSdk 35 versionCode 1 }
    buildTypes { release { minifyEnabled true } }
}
"""

CLEAN_DATA_SAFETY = json.dumps({
    "privacy_policy": "https://example.com/privacy",
    "data": {"collect": ["device_id"], "share": []},
})


def write_clean_project(root):
    os.makedirs(os.path.join(root, "app"), exist_ok=True)
    with open(os.path.join(root, "AndroidManifest.xml"), "w") as fh:
        fh.write(CLEAN_MANIFEST)
    with open(os.path.join(root, "app", "build.gradle"), "w") as fh:
        fh.write(CLEAN_GRADLE)
    with open(os.path.join(root, "data_safety.json"), "w") as fh:
        fh.write(CLEAN_DATA_SAFETY)
    with open(os.path.join(root, "MainActivity.kt"), "w") as fh:
        fh.write("class MainActivity { fun f(n: android.app.NotificationManager) {} }\n")


def scan(path):
    ctx = ss.load_project(path)
    ss.run_project_checks(ctx)
    return ctx


def ids(ctx):
    return {f.check_id for f in ctx.findings}


class TestFixtureScan(unittest.TestCase):
    def setUp(self):
        self.ctx = scan(FIXTURE)

    def test_verdict_is_blocked(self):
        self.assertEqual(ss.verdict(self.ctx.findings), "BLOCKED")

    def test_target_sdk_flagged(self):
        self.assertIn("SS-003", ids(self.ctx))

    def test_debuggable_flagged(self):
        self.assertIn("SS-009", ids(self.ctx))

    def test_cleartext_flagged(self):
        self.assertIn("SS-011", ids(self.ctx))

    def test_legacy_storage_flagged(self):
        self.assertIn("SS-012", ids(self.ctx))

    def test_missing_label_and_round_icon(self):
        self.assertIn("SS-014", ids(self.ctx))
        self.assertIn("SS-015", ids(self.ctx))

    def test_exported_activity_unprotected(self):
        self.assertIn("SS-016", ids(self.ctx))

    def test_service_missing_exported(self):
        self.assertIn("SS-017", ids(self.ctx))

    def test_deep_link_no_autoverify(self):
        self.assertIn("SS-018", ids(self.ctx))

    def test_http_deep_link(self):
        self.assertIn("SS-019", ids(self.ctx))

    def test_network_config_cleartext(self):
        self.assertIn("SS-021", ids(self.ctx))

    def test_network_config_user_certs(self):
        self.assertIn("SS-022", ids(self.ctx))

    def test_restricted_permission(self):
        self.assertIn("SS-023", ids(self.ctx))

    def test_write_external_storage(self):
        self.assertIn("SS-024", ids(self.ctx))

    def test_unused_dangerous_permission(self):
        self.assertIn("SS-025", ids(self.ctx))
        unused = [f for f in self.ctx.findings
                  if f.check_id == "SS-025" and "ACCESS_FINE_LOCATION" in f.title]
        self.assertTrue(unused)

    def test_no_data_safety(self):
        self.assertIn("SS-028", ids(self.ctx))

    def test_secrets_found_with_file_and_line(self):
        secrets = [f for f in self.ctx.findings if f.check_id == "SS-032"]
        self.assertGreaterEqual(len(secrets), 2)
        for f in secrets:
            self.assertTrue(f.path)
            self.assertGreater(f.line, 0)

    def test_tracker_sdk_found(self):
        self.assertIn("SS-033", ids(self.ctx))

    def test_webview_javascript_interface(self):
        self.assertIn("SS-035", ids(self.ctx))

    def test_webview_javascript_enabled(self):
        self.assertIn("SS-036", ids(self.ctx))

    def test_webview_file_access(self):
        self.assertIn("SS-037", ids(self.ctx))

    def test_webview_http_url(self):
        self.assertIn("SS-039", ids(self.ctx))

    def test_reflection_flagged(self):
        self.assertIn("SS-041", ids(self.ctx))

    def test_world_readable_flagged(self):
        self.assertIn("SS-042", ids(self.ctx))

    def test_gradle_compile_sdk(self):
        self.assertIn("SS-044", ids(self.ctx))

    def test_gradle_minify_off(self):
        self.assertIn("SS-045", ids(self.ctx))

    def test_gradle_target_sdk(self):
        self.assertIn("SS-046", ids(self.ctx))

    def test_findings_carry_file_and_line(self):
        for f in self.ctx.findings:
            if f.severity == "CRITICAL":
                self.assertTrue(f.path, f.check_id)


class TestCleanProject(unittest.TestCase):
    def test_clean_project_is_clear(self):
        tmp = tempfile.mkdtemp()
        try:
            write_clean_project(tmp)
            ctx = scan(tmp)
            crit = [f for f in ctx.findings if f.severity == "CRITICAL"]
            self.assertEqual(crit, [])
            self.assertEqual(ss.verdict(ctx.findings), "CLEAR")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestEdgeCases(unittest.TestCase):
    def test_empty_folder_reports_no_manifest(self):
        tmp = tempfile.mkdtemp()
        try:
            ctx = scan(tmp)
            self.assertIn("SS-001", ids(ctx))
            self.assertEqual(ss.verdict(ctx.findings), "BLOCKED")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_broken_manifest_xml(self):
        tmp = tempfile.mkdtemp()
        try:
            with open(os.path.join(tmp, "AndroidManifest.xml"), "w") as fh:
                fh.write("<manifest><unclosed>")
            ctx = scan(tmp)
            self.assertIn("SS-002", ids(ctx))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_oversized_asset(self):
        tmp = tempfile.mkdtemp()
        try:
            write_clean_project(tmp)
            big = os.path.join(tmp, "app", "big.bin")
            with open(big, "wb") as fh:
                fh.truncate(6 * 1024 * 1024)
            ctx = scan(tmp)
            self.assertIn("SS-047", ids(ctx))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestApkScan(unittest.TestCase):
    def _make_apk(self, path):
        manifest = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />'
            '<application android:debuggable="true"></application></manifest>'
        ).encode()
        dex = b"dex\n035\x00" + b"com.google.android.gms.ads.AdView" + b"AKIAIOSFODNN7EXAMPLE"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("AndroidManifest.xml", manifest)
            zf.writestr("classes.dex", dex)

    def test_apk_scan_finds_restricted_permission_and_secret(self):
        tmp = tempfile.mkdtemp()
        try:
            apk = os.path.join(tmp, "sample.apk")
            self._make_apk(apk)
            ctx = ss.scan_apk(apk)
            self.assertIn("SS-023", ids(ctx))
            self.assertIn("SS-032", ids(ctx))
            self.assertEqual(ss.verdict(ctx.findings), "BLOCKED")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_bad_apk_reported(self):
        tmp = tempfile.mkdtemp()
        try:
            bad = os.path.join(tmp, "bad.apk")
            with open(bad, "w") as fh:
                fh.write("not a zip")
            ctx = ss.scan_apk(bad)
            self.assertIn("SS-050", ids(ctx))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestReporting(unittest.TestCase):
    def test_json_report_shape(self):
        ctx = scan(FIXTURE)
        report = ss.build_report(ctx, FIXTURE)
        self.assertEqual(report["tool"], "StoreSeeker")
        self.assertEqual(report["verdict"], "BLOCKED")
        self.assertEqual(report["summary"]["total"], len(ctx.findings))
        self.assertGreater(report["summary"]["critical"], 0)
        self.assertIn("AUTHORIZED USE ONLY", report["disclaimer"])
        for f in report["findings"]:
            self.assertIn("id", f)
            self.assertIn("file", f)
            self.assertIn("line", f)
            self.assertIn("fix", f)

    def test_text_report_contains_blocked_and_disclaimer(self):
        ctx = scan(FIXTURE)
        text = ss.render_text(ctx, FIXTURE)
        self.assertIn("BLOCKED", text)
        self.assertIn("AUTHORIZED USE ONLY", text)
        self.assertIn("MainActivity.kt", text)

    def test_main_exit_codes(self):
        self.assertEqual(ss.main([FIXTURE]), 1)  # BLOCKED
        tmp = tempfile.mkdtemp()
        try:
            write_clean_project(tmp)
            self.assertEqual(ss.main([tmp]), 0)  # CLEAR
            self.assertEqual(ss.main(["--format", "json", tmp]), 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_main_missing_target_returns_2(self):
        self.assertEqual(ss.main(["/definitely/not/a/real/path"]), 2)


if __name__ == "__main__":
    unittest.main()

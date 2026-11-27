package com.example.sample

import android.app.NotificationManager
import android.content.Context
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.camera.lifecycle.ProcessCameraProvider
import com.google.android.gms.ads.AdView

// Deliberately risky sample code, written by Rio for StoreSeeker tests.
class MainActivity {

    // Hardcoded credentials below are FAKE example values for tests only.
    private val awsKey = "AKIAIOSFODNN7EXAMPLE"
    private val apiKey = "AIzaSyAbcdefghijklmnopqrstuvwxyz0123456789"

    fun setup(context: Context, webView: WebView) {
        webView.settings.javaScriptEnabled = true
        webView.settings.setJavaScriptEnabled(true)
        webView.settings.setAllowFileAccess(true)
        webView.addJavascriptInterface(Bridge(), "AndroidBridge")
        webView.loadUrl("http://example.com/welcome")
        webView.loadUrl("https://example.com/safe")

        val ads = AdView(context)
        val notifications = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val camera = ProcessCameraProvider.getInstance(context)
        val clazz = Class.forName("com.example.sample.Hidden")
        val mode = Context.MODE_WORLD_READABLE
    }

    class Bridge {
        @JavascriptInterface
        fun ping(): String = "pong"
    }
}

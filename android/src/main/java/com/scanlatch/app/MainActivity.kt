package com.scanlatch.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import androidx.fragment.app.FragmentActivity
import com.scanlatch.app.ui.BiometricGate
import com.scanlatch.app.ui.MainViewModel
import com.scanlatch.app.ui.ScanLatchRoot
import com.scanlatch.app.ui.theme.ScanLatchTheme

class MainActivity : FragmentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ScanLatchTheme {
                ScanLatchRoot(viewModel = viewModel, activity = this)
            }
        }
        // A fresh launch may itself be the deep link or the scanner shortcut.
        if (savedInstanceState == null) handleEntryIntent(intent)
    }

    // launchMode="singleTask": a second link/shortcut arrives here, not onCreate.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleEntryIntent(intent)
    }

    private fun handleEntryIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.getBooleanExtra(ScanLatchTileService.EXTRA_OPEN_SCANNER, false)) {
            viewModel.requestScanner()
            return
        }
        if (intent.action != Intent.ACTION_VIEW) return
        val data: Uri = intent.data ?: return
        if (!"scanlatch".equals(data.scheme, ignoreCase = true)) return
        if (!"approve".equals(data.host, ignoreCase = true)) return
        // scanlatch://approve?v=1&origin=...&sid=...&code=...&exp=...
        // It is a payload transport only: the payload is re-probed against the
        // site and the user still confirms. Same sid is handled once.
        val v = data.getQueryParameter("v")?.toIntOrNull() ?: return
        val origin = data.getQueryParameter("origin") ?: return
        val sid = data.getQueryParameter("sid") ?: return
        val code = data.getQueryParameter("code") ?: return
        val exp = data.getQueryParameter("exp")?.toLongOrNull() ?: return
        // Never probe before the app lock is unlocked: ScanLatchRoot consumes
        // this pending link only after !locked.
        viewModel.enqueueDeepLink(v, origin, sid, code, exp)
    }

    // Routes the API 26-29 Keyguard credential confirmation result back to BiometricGate.
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        BiometricGate.onActivityResult(this, requestCode, resultCode)
    }
}

@Preview(showBackground = true)
@Composable
private fun PreviewPlaceholder() {
    // Tooling-only preview; the real UI is exercised on device/emulator.
    ScanLatchTheme { }
}

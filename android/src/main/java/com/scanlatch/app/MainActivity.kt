package com.scanlatch.app

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.Composable
import androidx.compose.ui.tooling.preview.Preview
import androidx.fragment.app.FragmentActivity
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
    }
}

@Preview(showBackground = true)
@Composable
private fun PreviewPlaceholder() {
    // Tooling-only preview; the real UI is exercised on device/emulator.
    ScanLatchTheme { }
}

package com.scanlatch.app

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Quick Settings tile: opens the in-app scanner.
 *
 * Holds no Activity/View reference and creates the PendingIntent on demand in
 * onClick(). API 34+ must use the PendingIntent overload of
 * startActivityAndCollapse; older releases use the Intent overload.
 */
class ScanLatchTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        try {
            qsTile?.apply {
                label = getString(R.string.tile_scan_label)
                state = Tile.STATE_INACTIVE
                updateTile()
            }
        } catch (_: Exception) {
            // Some OEM quick-settings implementations throw while not bound.
        }
    }

    // The lint detector flags the Intent overload even though it is only reached
    // below API 34 (on 34+ the app targets UPSIDE_DOWN_CAKE and that overload
    // throws, so the PendingIntent branch above is the one that runs).
    @SuppressLint("StartActivityAndCollapseDeprecated")
    override fun onClick() {
        super.onClick()
        val intent = Intent(this, MainActivity::class.java).apply {
            action = Intent.ACTION_MAIN
            addCategory(Intent.CATEGORY_LAUNCHER)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            putExtra(EXTRA_OPEN_SCANNER, true)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending = PendingIntent.getActivity(
                    this,
                    0,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        } catch (_: Exception) {
            // Tile click must never crash the system UI process.
        }
    }

    companion object {
        const val EXTRA_OPEN_SCANNER = "scanlatch.open_scanner"
    }
}

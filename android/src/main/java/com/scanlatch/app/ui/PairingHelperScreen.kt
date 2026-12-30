package com.scanlatch.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.scanlatch.app.data.AdminKeyEntry
import com.scanlatch.app.data.AdminKeysMerge
import com.scanlatch.app.data.AdminKeysMergeResult
import com.scanlatch.app.data.SiteRole
import com.scanlatch.app.ui.theme.LocalScanLatchColors
import com.scanlatch.app.ui.theme.MonoNumeric

/** Render `kid:spki_b64url` as a QR bitmap (public material only). */
private fun qrBitmapOf(text: String, sizePx: Int = 480): Bitmap? {
    return try {
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bitmap.setPixel(x, y, if (matrix.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
            }
        }
        bitmap
    } catch (_: Exception) {
        null
    }
}

private fun parsePairingPayload(raw: String): AdminKeyEntry? {
    val text = raw.trim()
    if (text.isEmpty()) return null
    val colon = text.indexOf(':')
    if (colon <= 0 || colon != text.lastIndexOf(':')) return null
    val kid = text.substring(0, colon)
    val spki = text.substring(colon + 1)
    if (AdminKeysMerge.validateEntry(kid, spki) != null) return null
    return AdminKeyEntry(kid, spki)
}

/**
 * Backup-admin pairing helper.
 *
 * Zero private-key export: this screen only shows this device's PUBLIC
 * `kid:spki` (from the Keystore certificate / stored site record) and merges
 * another device's public key into the SCANLATCH_ADMIN_KEYS value.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingHelperScreen(viewModel: MainViewModel, onBack: () -> Unit) {
    val colors = LocalScanLatchColors.current
    val context = LocalContext.current
    val sites by viewModel.sites.collectAsStateWithLifecycle()
    val adminSites = sites.filter { it.role == SiteRole.ADMIN && it.kid != null }
    var existingValue by remember { mutableStateOf("") }
    var scanned by remember { mutableStateOf<AdminKeyEntry?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<String?>(null) }
    var resultHint by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }

    fun copy(text: String, label: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText(label, text))
        viewModel.setNotice("已复制")
    }

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("备用管理员配对助手", color = colors.textPrimary) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回", tint = colors.textPrimary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.background),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
        ) {
            Text(
                "只交换公钥（kid:spki），私钥永不离开本机 Keystore。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(12.dp))

            if (adminSites.isEmpty()) {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Text(
                        "本机还没有管理员站点。请先在首页添加管理站点并完成初始化。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }

            adminSites.forEach { site ->
                val kid = site.kid ?: return@forEach
                val material = "$kid:${site.spkiB64}"
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(originHost(site.origin), style = MaterialTheme.typography.titleSmall, color = colors.textPrimary)
                        Spacer(Modifier.height(8.dp))
                        val bitmap = remember(material) { qrBitmapOf(material) }
                        if (bitmap != null) {
                            Image(
                                bitmap = bitmap.asImageBitmap(),
                                contentDescription = "本机管理员公钥二维码",
                                modifier = Modifier.size(200.dp),
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = material,
                            style = MonoNumeric.copy(fontSize = 10.sp),
                            color = colors.textSecondary,
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = { copy(material, "scanlatch_admin_key") },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) { Text("复制 kid:spki") }
                    }
                }
            }

            Spacer(Modifier.height(6.dp))
            Text("合并 SCANLATCH_ADMIN_KEYS", style = MaterialTheme.typography.titleSmall, color = colors.textPrimary)
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = existingValue,
                onValueChange = { existingValue = it },
                label = { Text("粘贴现有 SCANLATCH_ADMIN_KEYS 旧值") },
                placeholder = { Text("kid1:spki1,kid2:spki2") },
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { scanning = true },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                    modifier = Modifier.weight(1f),
                ) { Text("扫码读取备用机公钥") }
                OutlinedButton(
                    onClick = { scanned = null },
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, colors.border),
                ) { Text("清除") }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                text = scanned?.let { "已读取：${it.kid}" } ?: "尚未读取备用机公钥",
                style = MaterialTheme.typography.bodySmall,
                color = if (scanned != null) colors.accent else colors.textSecondary,
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = {
                    error = null
                    result = null
                    val entry = scanned
                    if (entry == null) {
                        error = "请先扫码读取备用机公钥"
                        return@Button
                    }
                    when (val merged = AdminKeysMerge.merge(existingValue, listOf(entry))) {
                        is AdminKeysMergeResult.Ok -> {
                            result = merged.value
                            resultHint = if (merged.added == 0) "未新增公钥（已存在）" else "已新增 ${merged.added} 把公钥"
                        }
                        is AdminKeysMergeResult.Error -> error = merged.message
                    }
                },
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            ) { Text("生成完整 SCANLATCH_ADMIN_KEYS") }

            error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = colors.danger, style = MaterialTheme.typography.bodySmall)
            }
            result?.let { value ->
                Spacer(Modifier.height(12.dp))
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.accentBorder),
                ) {
                    Column(Modifier.padding(14.dp)) {
                        Text("完整值（直接粘贴到 Cloudflare 环境变量）", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                        Spacer(Modifier.height(6.dp))
                        Text(value, style = MonoNumeric.copy(fontSize = 11.sp), color = colors.textPrimary)
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = { copy(value, "SCANLATCH_ADMIN_KEYS") },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) { Text("复制完整值") }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            resultHint.ifBlank { "修改环境变量后需重新部署 Worker 才会生效。" },
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.warning,
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Text(
                "修改 Cloudflare 的 SCANLATCH_ADMIN_KEYS 后必须重新部署 Worker 才生效（最多 ${AdminKeysMerge.MAX_KEYS} 把公钥）。",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
        }
    }

    if (scanning) {
        QrScannerDialog(
            title = "扫描备用机管理员公钥",
            onDecoded = { raw ->
                scanning = false
                val entry = parsePairingPayload(raw)
                if (entry == null) {
                    error = "不是有效的管理员公钥二维码（kid:spki）"
                } else {
                    scanned = entry
                    error = null
                }
            },
            onCancel = { scanning = false },
            onUnavailable = { message ->
                scanning = false
                error = message
            },
        )
    }
}

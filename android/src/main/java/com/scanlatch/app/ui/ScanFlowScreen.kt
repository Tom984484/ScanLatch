package com.scanlatch.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.basicMarquee
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.ui.theme.LocalScanLatchColors
import com.scanlatch.app.ui.theme.MonoNumeric
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanFlowScreen(
    state: ScanUiState,
    viewModel: MainViewModel,
    activity: FragmentActivity,
    onRescan: () -> Unit,
    deepLink: Boolean = false,
) {
    val colors = LocalScanLatchColors.current
    // Approval and TOFU screens carry live challenge codes: block screenshots/recording.
    SecureScreenFlag(state is ScanUiState.Approval || state is ScanUiState.Tofu)
    val title = when (state) {
        is ScanUiState.Approval -> "批准登录"
        is ScanUiState.Tofu -> "首次访问"
        is ScanUiState.Loading -> "正在核验"
        else -> "扫码结果"
    }
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text(title, color = colors.textPrimary) },
                navigationIcon = {
                    IconButton(onClick = { viewModel.clearScan() }) {
                        Icon(Icons.Outlined.Close, contentDescription = "关闭", tint = colors.textPrimary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.background),
            )
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            when (state) {
                ScanUiState.Idle -> Unit
                is ScanUiState.Loading -> LoadingContent(state.origin)
                is ScanUiState.Approval -> ApprovalContent(
                    state = state,
                    activity = activity,
                    viewModel = viewModel,
                    deepLink = deepLink,
                )
                is ScanUiState.Tofu -> TofuContent(state = state, activity = activity, viewModel = viewModel)
                is ScanUiState.Pending -> ResultContent(
                    icon = Icons.Outlined.Lock,
                    iconTint = colors.accent,
                    iconBg = colors.accentSoft,
                    title = state.title,
                    message = state.message,
                    origin = state.origin,
                    primaryLabel = "返回首页",
                    onPrimary = { viewModel.clearScan() },
                    secondaryLabel = null,
                    onSecondary = null,
                )
                is ScanUiState.Rejected -> ResultContent(
                    icon = Icons.Outlined.Warning,
                    iconTint = colors.warning,
                    iconBg = colors.warning.copy(alpha = 0.14f),
                    title = "无法访问",
                    message = state.message,
                    origin = state.origin,
                    primaryLabel = "返回首页",
                    onPrimary = { viewModel.clearScan() },
                    secondaryLabel = null,
                    onSecondary = null,
                )
                is ScanUiState.Success -> ResultContent(
                    icon = Icons.Outlined.CheckCircle,
                    iconTint = colors.accent,
                    iconBg = colors.accentSoft,
                    title = "已批准登录",
                    message = "请返回浏览器。",
                    origin = state.origin,
                    primaryLabel = "完成",
                    onPrimary = { viewModel.clearScan() },
                    secondaryLabel = null,
                    onSecondary = null,
                )
                is ScanUiState.Error -> ResultContent(
                    icon = Icons.Outlined.ErrorOutline,
                    iconTint = colors.danger,
                    iconBg = colors.dangerSoft,
                    title = state.title,
                    message = state.message,
                    origin = null,
                    primaryLabel = "重新扫码",
                    onPrimary = onRescan,
                    secondaryLabel = "返回首页",
                    onSecondary = { viewModel.clearScan() },
                )
            }
        }
    }
}

@Composable
private fun LoadingContent(origin: String?) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator(color = colors.accent)
        Spacer(Modifier.height(18.dp))
        Text("正在核验…", style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
        if (origin != null) {
            Spacer(Modifier.height(8.dp))
            Text(origin, style = MonoNumeric.copy(fontSize = 13.sp), color = colors.textSecondary, textAlign = TextAlign.Center)
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ApprovalContent(
    state: ScanUiState.Approval,
    activity: FragmentActivity,
    viewModel: MainViewModel,
    deepLink: Boolean = false,
) {
    val colors = LocalScanLatchColors.current
    val siteName = resolveSiteName(state.origin, state.site, state.probe.siteName)
    val location = listOf(state.probe.clientIp, state.probe.clientGeo)
        .filter { it.isNotBlank() }
        .joinToString(" · ")
        .ifBlank { "未知" }
    // Live countdown against the site's own server-calibrated clock; once the
    // challenge expires the approve button is disabled instead of failing late.
    var nowMs by remember(state.probe.expiresAt) { mutableStateOf(viewModel.calibratedNow(state.origin)) }
    LaunchedEffect(state.probe.expiresAt) {
        while (true) {
            nowMs = viewModel.calibratedNow(state.origin)
            delay(1000L)
        }
    }
    val expired = state.probe.expiresAt <= nowMs
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Text(
            text = siteName,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.ExtraBold,
            color = colors.textPrimary,
            textAlign = TextAlign.Center,
            maxLines = 1,
            modifier = Modifier
                .fillMaxWidth()
                .basicMarquee(),
        )
        Spacer(Modifier.height(2.dp))
        // Full origin, wrapped over as many lines as needed: a long host must be
        // readable on the very first frame (no single-line marquee truncation).
        Text(
            text = state.origin,
            style = MonoNumeric.copy(fontSize = 13.sp, fontWeight = FontWeight.SemiBold),
            color = colors.textPrimary,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(16.dp))

        if (deepLink) {
            // Deep links are only a payload transport: the site is re-probed and
            // the user must still confirm. Never trust the link itself.
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = colors.dangerSoft),
                border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.45f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp)) {
                    Text(
                        text = "请核验：若非本机刚刚发起，请拒绝",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = colors.danger,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "此确认页由外部链接打开，仅用于本次登录请求的载荷传递。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        Card(
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = colors.card),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 18.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("核对码", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = state.qr.code,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 44.sp,
                    letterSpacing = 5.sp,
                    color = colors.accent,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = if (expired) "二维码已过期，请刷新后重扫" else formatScanRemaining(state.probe.expiresAt, nowMs),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (expired) colors.danger else colors.textSecondary,
                )
            }
        }

        Spacer(Modifier.height(14.dp))
        Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = colors.card),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(16.dp)) {
                InfoRow(
                    label = "身份",
                    value = if (state.role == "admin") {
                        "管理员 · ${state.identity.kid ?: state.site.kid ?: ""}"
                    } else {
                        "成员 · ${state.identity.deviceId}"
                    },
                )
                InfoDivider()
                InfoRow(label = "IP", value = location)
                InfoDivider()
                InfoRow(label = "短指纹", value = state.identity.fingerprint, mono = true)
                InfoDivider()
                InfoRow(label = "浏览器 UA", value = state.probe.clientUa.ifBlank { "未知" })
            }
        }

        Spacer(Modifier.height(18.dp))
        Button(
            onClick = {
                if (state.identity.requiresUserAuth) {
                    // Legacy hardware-auth key: BiometricPrompt.CryptoObject unlocks it while signing.
                    viewModel.approveLogin()
                } else {
                    withBiometric(activity, "批准登录", biometricSubtitle("批准登录", siteName), viewModel) {
                        viewModel.approveLogin()
                    }
                }
            },
            enabled = !expired,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Icon(Icons.Outlined.Lock, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("批准登录", fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = { viewModel.clearScan() },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, colors.border),
        ) {
            Text("取消")
        }
        Spacer(Modifier.height(10.dp))
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun TofuContent(state: ScanUiState.Tofu, activity: FragmentActivity, viewModel: MainViewModel) {
    val colors = LocalScanLatchColors.current
    var remark by remember(state.origin, state.qr.sid) { mutableStateOf("") }
    val siteName = resolveSiteName(state.origin, null, state.probe.siteName)
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Text(
            text = siteName,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.ExtraBold,
            color = colors.textPrimary,
            textAlign = TextAlign.Center,
            maxLines = 1,
            modifier = Modifier
                .fillMaxWidth()
                .basicMarquee(),
        )
        Spacer(Modifier.height(2.dp))
        // Same rule as the approval screen: the real origin wraps, never truncates.
        Text(
            text = state.origin,
            style = MonoNumeric.copy(fontSize = 13.sp, fontWeight = FontWeight.SemiBold),
            color = colors.textPrimary,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(16.dp))

        Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = colors.card),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("短指纹", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = state.identity.fingerprint,
                    style = MonoNumeric.copy(fontSize = 30.sp, fontWeight = FontWeight.ExtraBold),
                    color = colors.accent,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "设备 ${state.identity.deviceId}",
                    style = MonoNumeric.copy(fontSize = 11.sp),
                    color = colors.textSecondary,
                )
            }
        }
        Spacer(Modifier.height(14.dp))

        OutlinedTextField(
            value = remark,
            // Typing must keep literal spaces: only control chars/newlines are filtered here.
            // Trimming happens once, at submit time (CryptoCodec.sanitizeRemark).
            onValueChange = { remark = CryptoCodec.filterRemarkInput(it) },
            label = { Text("备注（可选）") },
            placeholder = { Text("例如：我的备用手机") },
            supportingText = { Text("${remark.length}/100") },
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(14.dp))

        Button(
            onClick = {
                if (state.identity.requiresUserAuth) {
                    viewModel.submitTofu(remark)
                } else {
                    withBiometric(activity, "提交访问申请", biometricSubtitle("提交访问申请", siteName), viewModel) {
                        viewModel.submitTofu(remark)
                    }
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Text("提交申请", fontWeight = FontWeight.Bold, fontSize = 16.sp)
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = { viewModel.clearScan() },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.dp, colors.border),
        ) {
            Text("取消")
        }
        Spacer(Modifier.height(10.dp))
    }
}

@Composable
private fun ResultContent(
    icon: ImageVector,
    iconTint: Color,
    iconBg: Color,
    title: String,
    message: String,
    origin: String?,
    primaryLabel: String,
    onPrimary: () -> Unit,
    secondaryLabel: String?,
    onSecondary: (() -> Unit)?,
) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 26.dp, vertical = 34.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(78.dp)
                .clip(RoundedCornerShape(26.dp))
                .background(iconBg),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = iconTint, modifier = Modifier.size(42.dp))
        }
        Spacer(Modifier.height(22.dp))
        Text(title, style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary, textAlign = TextAlign.Center)
        Spacer(Modifier.height(10.dp))
        Text(message, style = MaterialTheme.typography.bodyLarge, color = colors.textSecondary, textAlign = TextAlign.Center)
        if (origin != null) {
            Spacer(Modifier.height(12.dp))
            Text(origin, style = MonoNumeric.copy(fontSize = 13.sp), color = colors.accent, textAlign = TextAlign.Center)
        }
        Spacer(Modifier.height(28.dp))
        Button(
            onClick = onPrimary,
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Text(primaryLabel, fontWeight = FontWeight.Bold)
        }
        if (secondaryLabel != null && onSecondary != null) {
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onSecondary,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Text(secondaryLabel)
            }
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String, mono: Boolean = false) {
    val colors = LocalScanLatchColors.current
    Column(Modifier.padding(vertical = 7.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
        Spacer(Modifier.height(3.dp))
        Text(
            text = value,
            style = if (mono) {
                MonoNumeric.copy(fontSize = 14.sp)
            } else {
                MaterialTheme.typography.bodyMedium
            },
            color = colors.textPrimary,
        )
    }
}

@Composable
private fun InfoDivider() {
    val colors = LocalScanLatchColors.current
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(colors.border),
    )
}

private fun formatScanRemaining(expiresAt: Long, now: Long): String {
    val delta = expiresAt - now
    if (delta <= 0L) return "已过期"
    val seconds = delta / 1000L
    val minutes = seconds / 60L
    return if (minutes > 0L) "${minutes} 分 ${seconds % 60L} 秒" else "${maxOf(1L, seconds)} 秒"
}

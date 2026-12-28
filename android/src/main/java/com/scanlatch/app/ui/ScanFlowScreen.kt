package com.scanlatch.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.material3.Switch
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.ui.theme.LocalScanLatchColors
import com.scanlatch.app.ui.theme.MonoNumeric

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanFlowScreen(
    state: ScanUiState,
    viewModel: MainViewModel,
    activity: FragmentActivity,
    onRescan: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    val biometricEnabled by viewModel.biometricForApprove.collectAsStateWithLifecycle()
    // Approval and TOFU screens carry live challenge codes: block screenshots/recording.
    SecureScreenFlag(state is ScanUiState.Approval || state is ScanUiState.Tofu)
    val title = when (state) {
        is ScanUiState.Approval -> "确认登录批准"
        is ScanUiState.Tofu -> "首次信任确认"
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
                    biometricEnabled = biometricEnabled,
                    activity = activity,
                    viewModel = viewModel,
                )
                is ScanUiState.Tofu -> TofuContent(state = state, viewModel = viewModel)
                is ScanUiState.Pending -> ResultContent(
                    icon = Icons.Outlined.Lock,
                    iconTint = colors.accent,
                    iconBg = colors.accentSoft,
                    title = "申请已提交",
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
                    message = "请回到浏览器，页面会自动完成放行。此二维码已消费，不能再次使用。",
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
        Text("正在向站点核验二维码…", style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
        if (origin != null) {
            Spacer(Modifier.height(8.dp))
            Text(origin, style = MonoNumeric.copy(fontSize = 13.sp), color = colors.textSecondary, textAlign = TextAlign.Center)
        }
    }
}

@Composable
private fun ApprovalContent(
    state: ScanUiState.Approval,
    biometricEnabled: Boolean,
    activity: FragmentActivity,
    viewModel: MainViewModel,
) {
    val colors = LocalScanLatchColors.current
    val biometricAvailable = BiometricGate.isAvailable(activity)
    val hardwareBound = state.identity.requiresUserAuth
    val willPrompt = hardwareBound || (biometricEnabled && biometricAvailable)
    val location = listOf(state.probe.clientIp, state.probe.clientGeo)
        .filter { it.isNotBlank() }
        .joinToString(" · ")
        .ifBlank { "未知" }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Text("批准本次浏览器登录", style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary)
        Spacer(Modifier.height(6.dp))
        Text(
            text = "请逐项核对下方信息与您当前浏览器完全一致。管理员与已获批成员批准后，浏览器将自动进入主站。",
            style = MaterialTheme.typography.bodyMedium,
            color = colors.textSecondary,
        )
        Spacer(Modifier.height(16.dp))

        Card(
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = colors.card),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("受保护站点（完整域名 / Punycode）", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = state.origin,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.ExtraBold,
                    color = colors.textPrimary,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(18.dp))
                Text("4 位核对码 · 必须与网页一致", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = state.qr.code,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.ExtraBold,
                    fontSize = 44.sp,
                    letterSpacing = 5.sp,
                    color = colors.accent,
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
                    label = "批准身份",
                    value = if (state.role == "admin") {
                        "管理员 · ${state.identity.kid ?: state.site.kid ?: ""}"
                    } else {
                        "已授权成员 · ${state.identity.deviceId}"
                    },
                )
                InfoDivider()
                InfoRow(label = "请求方 IP 归属地", value = location)
                InfoDivider()
                InfoRow(label = "浏览器 UA", value = state.probe.clientUa.ifBlank { "未知" })
                InfoDivider()
                InfoRow(label = "本机短指纹", value = state.identity.fingerprint, mono = true)
                InfoDivider()
                InfoRow(
                    label = "二维码剩余有效期",
                    value = formatScanRemaining(state.probe.expiresAt, viewModel.calibratedNow()),
                )
            }
        }

        Spacer(Modifier.height(12.dp))
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = colors.warning.copy(alpha = 0.10f)),
            border = BorderStroke(1.dp, colors.warning.copy(alpha = 0.30f)),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = "请警惕实时中继钓鱼（QRLJacking）：如果域名、核对码或浏览器 UA 与您当前操作不一致，请勿批准。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.warning,
                modifier = Modifier.padding(13.dp),
            )
        }

        if (state.role == "member" && !hardwareBound && (!biometricAvailable || !biometricEnabled)) {
            Spacer(Modifier.height(12.dp))
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = colors.dangerSoft),
                border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = "当前无生物识别保护：本机未设置锁屏/强生物识别，或已关闭批准前验证，本次批准不会进行身份验证。建议先设置指纹或面容并开启生物识别。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.danger,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(13.dp),
                )
            }
        }

        Spacer(Modifier.height(14.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("批准前进行生物识别", style = MaterialTheme.typography.titleSmall, color = colors.textPrimary)
                Text(
                    text = when {
                        hardwareBound -> "该站点密钥已绑定硬件生物识别，每次签名都会强制验证"
                        biometricAvailable -> "默认开启；可在本页临时关闭"
                        else -> "本机未设置生物识别，将直接确认"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }
            Switch(
                checked = if (hardwareBound) true else biometricEnabled,
                onCheckedChange = { viewModel.setBiometricForApprove(it) },
                enabled = biometricAvailable && !hardwareBound,
            )
        }

        Spacer(Modifier.height(18.dp))
        Button(
            onClick = {
                if (hardwareBound) {
                    // Hardware layer gate: BiometricPrompt.CryptoObject unlocks the key while signing.
                    viewModel.approveLogin()
                } else if (willPrompt) {
                    BiometricGate.authenticate(
                        activity = activity,
                        title = "批准浏览器登录",
                        subtitle = "确认是您本人在 ${state.origin} 登录",
                        onSuccess = { viewModel.approveLogin() },
                        onError = { viewModel.setNotice(it) },
                    )
                } else {
                    viewModel.approveLogin()
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Icon(Icons.Outlined.Lock, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text(if (willPrompt) "生物识别并批准登录" else "直接批准登录", fontWeight = FontWeight.Bold, fontSize = 16.sp)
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
            Text("取消，不批准")
        }
        Spacer(Modifier.height(10.dp))
    }
}

@Composable
private fun TofuContent(state: ScanUiState.Tofu, viewModel: MainViewModel) {
    val colors = LocalScanLatchColors.current
    var remark by remember(state.origin, state.qr.sid) { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 12.dp),
    ) {
        Card(
            shape = RoundedCornerShape(18.dp),
            colors = CardDefaults.cardColors(containerColor = colors.warning.copy(alpha = 0.11f)),
            border = BorderStroke(1.dp, colors.warning.copy(alpha = 0.32f)),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(Modifier.padding(15.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Warning, contentDescription = null, tint = colors.warning)
                    Spacer(Modifier.width(8.dp))
                    Text("首次信任（TOFU）提醒", style = MaterialTheme.typography.titleMedium, color = colors.warning)
                }
                Spacer(Modifier.height(7.dp))
                Text(
                    text = "本机尚未绑定此站点。请逐字核对域名，警惕形近字母、Punycode 仿冒或二维码被替换；确认后将向该站点提交本机访问申请。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }
        }
        Spacer(Modifier.height(16.dp))

        Card(
            shape = RoundedCornerShape(22.dp),
            colors = CardDefaults.cardColors(containerColor = colors.card),
            border = BorderStroke(1.dp, colors.border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("您正在向以下站点申请访问", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = state.origin,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.ExtraBold,
                    color = colors.textPrimary,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    text = "站点模式：${state.probe.mode}（多用户审批） · 核对码 ${state.qr.code}",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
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
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text("本机短指纹（请让管理员核对）", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = state.identity.fingerprint,
                    style = MonoNumeric.copy(fontSize = 30.sp, fontWeight = FontWeight.ExtraBold),
                    color = colors.accent,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "设备 ID：${state.identity.deviceId}",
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
            label = { Text("申请备注（可选，≤ 100 字符）") },
            placeholder = { Text("例如：我的备用手机") },
            supportingText = { Text("${remark.length}/100 · 将纯文本展示给管理员") },
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(16.dp))

        Button(
            onClick = { viewModel.submitTofu(remark) },
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Text("提交首次信任申请", fontWeight = FontWeight.Bold, fontSize = 16.sp)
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
            Text("取消，不申请")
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

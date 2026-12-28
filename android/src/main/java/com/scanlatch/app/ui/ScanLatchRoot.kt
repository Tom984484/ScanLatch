package com.scanlatch.app.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.scanlatch.app.R
import com.scanlatch.app.data.AdminListData
import com.scanlatch.app.data.AdminSetup
import com.scanlatch.app.data.AuditEvent
import com.scanlatch.app.data.GrantInfo
import com.scanlatch.app.data.OriginNormalizer
import com.scanlatch.app.data.PendingRequest
import com.scanlatch.app.data.SiteRecord
import com.scanlatch.app.data.SiteRole
import com.scanlatch.app.ui.theme.LocalScanLatchColors
import com.scanlatch.app.ui.theme.MonoNumeric
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private sealed interface Screen {
    data object Home : Screen
    data object AddSite : Screen
    data class AdminDetail(val origin: String) : Screen
}

@Composable
fun ScanLatchRoot(viewModel: MainViewModel, activity: FragmentActivity) {
    val colors = LocalScanLatchColors.current
    val context = LocalContext.current
    val sites by viewModel.sites.collectAsStateWithLifecycle()
    val refreshing by viewModel.refreshing.collectAsStateWithLifecycle()
    val setup by viewModel.lastSetup.collectAsStateWithLifecycle()
    val recovery by viewModel.recovery.collectAsStateWithLifecycle()
    val scanState by viewModel.scanState.collectAsStateWithLifecycle()
    val notice by viewModel.notice.collectAsStateWithLifecycle()
    val storeError by viewModel.storeError.collectAsStateWithLifecycle()
    val adminData by viewModel.adminData.collectAsStateWithLifecycle()

    var screen by remember { mutableStateOf<Screen>(Screen.Home) }
    var scannerOpen by remember { mutableStateOf(false) }

    DisposableEffect(activity) {
        viewModel.attachActivity(activity)
        onDispose { viewModel.detachActivity(activity) }
    }

    LaunchedEffect(notice) {
        val message = notice
        if (message != null) {
            Toast.makeText(context, message, Toast.LENGTH_LONG).show()
            viewModel.clearNotice()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background),
    ) {
        when {
            setup != null -> SetupPanelScreen(
                setup = setup!!,
                onDone = {
                    viewModel.clearSetup()
                    screen = Screen.Home
                },
            )

            recovery != null -> RecoveryScreen(
                recovery = recovery!!,
                activity = activity,
                viewModel = viewModel,
                onMemberRescanned = { scannerOpen = true },
            )

            scanState !is ScanUiState.Idle -> ScanFlowScreen(
                state = scanState,
                viewModel = viewModel,
                activity = activity,
                onRescan = {
                    viewModel.clearScan()
                    scannerOpen = true
                },
            )

            screen is Screen.AdminDetail -> {
                val origin = (screen as Screen.AdminDetail).origin
                AdminSiteScreen(
                    origin = origin,
                    viewModel = viewModel,
                    activity = activity,
                    data = adminData[origin],
                    onBack = { screen = Screen.Home },
                )
            }

            screen is Screen.AddSite -> AddSiteScreen(
                activity = activity,
                viewModel = viewModel,
                onBack = { screen = Screen.Home },
            )

            else -> HomeScreen(
                sites = sites,
                refreshing = refreshing,
                storeError = storeError,
                onDismissStoreError = { viewModel.clearStoreError() },
                onScan = { scannerOpen = true },
                onAddSite = { screen = Screen.AddSite },
                onOpenAdmin = { origin -> screen = Screen.AdminDetail(origin) },
                onRefresh = { viewModel.refreshAdminBadges() },
            )
        }
    }

    if (scannerOpen) {
        QrScannerDialog(
            title = "扫描扫闩二维码",
            onDecoded = { raw ->
                scannerOpen = false
                viewModel.handleScan(raw)
            },
            onCancel = { scannerOpen = false },
            onUnavailable = { message ->
                scannerOpen = false
                viewModel.setNotice(message)
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeScreen(
    sites: List<SiteRecord>,
    refreshing: Boolean,
    storeError: String?,
    onDismissStoreError: () -> Unit,
    onScan: () -> Unit,
    onAddSite: () -> Unit,
    onOpenAdmin: (String) -> Unit,
    onRefresh: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    // No auto-refresh on composition: admin keys are per-use biometric-bound, so
    // refreshing here would pop one fingerprint prompt per admin site on cold start.
    // Refresh happens only on an explicit user gesture (pull-to-refresh).
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Image(
                            painter = painterResource(R.drawable.ic_brand_mark),
                            contentDescription = "扫闩 ScanLatch",
                            modifier = Modifier.size(30.dp),
                        )
                        Spacer(Modifier.width(9.dp))
                        Column {
                            Text(
                                text = "扫闩 ScanLatch",
                                style = MaterialTheme.typography.headlineSmall,
                                color = colors.textPrimary,
                            )
                            Text(
                                text = "硬件密钥 · 纯二维码边缘门禁",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.textSecondary,
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onRefresh, enabled = !refreshing) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "刷新待审红点", tint = colors.textPrimary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.background),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            if (storeError != null) {
                Card(
                    shape = RoundedCornerShape(0.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.dangerSoft),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = storeError,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.danger,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        TextButton(onClick = onDismissStoreError) {
                            Text("知道了", color = colors.danger, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Button(
                    onClick = onScan,
                    modifier = Modifier
                        .weight(1f)
                        .height(54.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.accent,
                        contentColor = colors.onAccent,
                    ),
                ) {
                    Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("扫一扫", fontWeight = FontWeight.Bold, fontSize = 16.sp)
                }
                OutlinedButton(
                    onClick = onAddSite,
                    modifier = Modifier.height(54.dp),
                    shape = RoundedCornerShape(16.dp),
                    border = BorderStroke(1.dp, colors.border),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.textPrimary),
                ) {
                    Icon(Icons.Outlined.Add, contentDescription = null)
                    Spacer(Modifier.width(3.dp))
                    Text("添加站点")
                }
            }

            PullToRefreshBox(
                isRefreshing = refreshing,
                onRefresh = onRefresh,
                modifier = Modifier.fillMaxSize(),
            ) {
                if (sites.isEmpty()) {
                    EmptyHome()
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 14.dp, bottom = 28.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        item {
                            Text(
                                text = "我的站点",
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.textSecondary,
                                modifier = Modifier.padding(bottom = 2.dp),
                            )
                        }
                        items(sites, key = { it.origin }) { site ->
                            SiteCard(site = site, onOpenAdmin = onOpenAdmin)
                        }
                        item {
                            Text(
                                text = "下拉或点右上角刷新，才会逐个验证身份并重新拉取各管理站点的待审红点（冷启动不自动刷新，避免连环弹出生物识别）；站点元数据仅保存在本机 AES-GCM 加密存储中。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                                modifier = Modifier.padding(top = 6.dp),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyHome() {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(76.dp)
                .clip(RoundedCornerShape(24.dp))
                .background(colors.accentSoft),
            contentAlignment = Alignment.Center,
        ) {
            Image(
                painter = painterResource(R.drawable.ic_brand_mark),
                contentDescription = null,
                modifier = Modifier.size(44.dp),
            )
        }
        Spacer(Modifier.height(18.dp))
        Text("还没有站点", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
        Spacer(Modifier.height(8.dp))
        Text(
            text = "首次使用请点「添加站点」生成管理员密钥；若管理员已把本机设为成员，直接点「扫一扫」扫描网页二维码即可。",
            style = MaterialTheme.typography.bodyMedium,
            color = colors.textSecondary,
        )
    }
}

@Composable
private fun SiteCard(site: SiteRecord, onOpenAdmin: (String) -> Unit) {
    val colors = LocalScanLatchColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = site.role == SiteRole.ADMIN) { onOpenAdmin(site.origin) },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = colors.card),
        border = BorderStroke(1.dp, colors.border),
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = site.origin,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(5.dp))
                    Text(
                        text = "短指纹 ${site.fingerprint}",
                        style = MonoNumeric.copy(fontSize = 12.sp),
                        color = colors.textSecondary,
                    )
                }
                if (site.role == SiteRole.ADMIN && site.pendingCount > 0) {
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(CircleShape)
                            .background(colors.danger),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = if (site.pendingCount > 99) "99+" else site.pendingCount.toString(),
                            color = Color.White,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                RoleBadge(role = site.role)
                if (site.role == SiteRole.MEMBER && site.pending) {
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "待管理员审批",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.warning,
                    )
                }
                Spacer(Modifier.weight(1f))
                if (site.role == SiteRole.ADMIN) {
                    Icon(
                        imageVector = Icons.Outlined.ChevronRight,
                        contentDescription = "进入管理后台",
                        tint = colors.textSecondary,
                    )
                }
            }
        }
    }
}

@Composable
private fun RoleBadge(role: SiteRole) {
    val colors = LocalScanLatchColors.current
    val isAdmin = role == SiteRole.ADMIN
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(if (isAdmin) colors.accentSoft else colors.secondarySurface)
            .border(1.dp, if (isAdmin) colors.accentBorder else colors.border, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(
            text = if (isAdmin) "管理员" else "成员",
            style = MaterialTheme.typography.labelMedium,
            color = if (isAdmin) colors.accent else colors.textSecondary,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddSiteScreen(activity: FragmentActivity, viewModel: MainViewModel, onBack: () -> Unit) {
    val colors = LocalScanLatchColors.current
    var input by remember { mutableStateOf("") }
    val normalized = remember(input) { OriginNormalizer.normalize(input) }
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("添加管理站点", color = colors.textPrimary) },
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
                .padding(horizontal = 20.dp, vertical = 14.dp),
        ) {
            Text("管理员设防", style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary)
            Spacer(Modifier.height(8.dp))
            Text(
                text = "输入站点地址后，App 会在 Android Keystore 中生成该站专属的 ECDSA P-256 密钥对与 kid；私钥永不出设备。",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(22.dp))
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                label = { Text("站点地址（Origin）") },
                placeholder = { Text("https://panel.example.com") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = if (normalized != null) {
                    "规范化结果：$normalized"
                } else {
                    "仅允许 https://；本地开发仅允许 http://127.0.0.1 与 http://localhost。"
                },
                style = MaterialTheme.typography.bodySmall,
                color = if (normalized != null) colors.accent else colors.textSecondary,
            )
            Spacer(Modifier.height(26.dp))
            Button(
                onClick = {
                    val origin = normalized ?: return@Button
                    if (!BiometricGate.isBiometricAvailable(activity)) {
                        viewModel.setNotice("本机未设置锁屏或强生物识别（指纹/面部），无法生成受生物识别保护的管理员密钥")
                        return@Button
                    }
                    BiometricGate.authenticate(
                        activity = activity,
                        title = "生成管理员密钥",
                        subtitle = "验证身份后将在安全硬件中生成新的 P-256 密钥",
                        onSuccess = { viewModel.addAdminSite(origin) },
                        onError = { viewModel.setNotice(it) },
                    )
                },
                enabled = normalized != null,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent,
                ),
            ) {
                Icon(Icons.Outlined.Lock, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("验证身份并生成密钥", fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = onBack,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Text("取消")
            }
            Spacer(Modifier.height(18.dp))
            Text(
                text = "提示：生成后请立即复制 SCANLATCH_ADMIN_KEYS、SCANLATCH_SESSION_SECRET 到 Cloudflare；会话密钥只显示一次。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SetupPanelScreen(setup: AdminSetup, onDone: () -> Unit) {
    val colors = LocalScanLatchColors.current
    var confirmExit by remember { mutableStateOf(false) }
    // One-time SCANLATCH_SESSION_SECRET is on screen: block screenshots and screen recording.
    SecureScreenFlag(true)
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("管理员配置面板", color = colors.textPrimary) },
                navigationIcon = {
                    IconButton(onClick = { confirmExit = true }) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "完成", tint = colors.textPrimary)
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
                .padding(horizontal = 20.dp, vertical = 14.dp),
        ) {
            Text("一次性配置材料", style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary)
            Spacer(Modifier.height(8.dp))
            Text(
                text = "请逐项复制到 Cloudflare 的环境变量与 Secrets。SCANLATCH_SESSION_SECRET 由本机一次性生成，显示后不落盘；离开此页将无法再次查看。",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(12.dp))
            Text(
                text = "站点：${setup.origin}\n短指纹：${setup.fingerprint}\nkid：${setup.kid}",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(8.dp))
            CopyBlock("SCANLATCH_ORIGIN", setup.origin)
            CopyBlock("SCANLATCH_ADMIN_KEYS", setup.adminKeysLine)
            CopyBlock("SCANLATCH_SESSION_SECRET（仅显示一次）", setup.sessionSecret)
            Spacer(Modifier.height(8.dp))
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = colors.dangerSoft),
                border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.3f)),
            ) {
                Text(
                    text = "安全提醒：不要把 SCANLATCH_SESSION_SECRET 或管理员私钥发给任何人。Cloudflare 绑定 D1 时请勿开启读副本。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.danger,
                    modifier = Modifier.padding(14.dp),
                )
            }
            Spacer(Modifier.height(20.dp))
            Button(
                onClick = onDone,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            ) {
                Text("我已妥善保存，完成", fontWeight = FontWeight.Bold)
            }
        }
    }
    if (confirmExit) {
        AlertDialog(
            onDismissRequest = { confirmExit = false },
            title = { Text("确认关闭配置面板？") },
            text = {
                Text("SCANLATCH_SESSION_SECRET 是仅显示一次的一次性密钥，关闭后无法在本机再次查看。请确认已把 SCANLATCH_ORIGIN、SCANLATCH_ADMIN_KEYS 与该密钥保存到 Cloudflare。")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmExit = false
                        onDone()
                    },
                ) {
                    Text("我已保存，关闭", color = colors.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmExit = false }) { Text("返回查看") }
            },
        )
    }
}

@Composable
private fun CopyBlock(label: String, value: String) {
    val colors = LocalScanLatchColors.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    Column(Modifier.padding(vertical = 7.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
        Spacer(Modifier.height(5.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(colors.secondarySurface)
                .border(1.dp, colors.border, RoundedCornerShape(14.dp))
                .padding(start = 12.dp, top = 6.dp, bottom = 6.dp, end = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = value,
                style = MonoNumeric.copy(fontSize = 12.sp, lineHeight = 18.sp),
                color = colors.textPrimary,
                modifier = Modifier.weight(1f),
            )
            IconButton(
                onClick = {
                    scope.launch {
                        val clip = ClipData.newPlainText(label, value)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            // Android 13+: hide the copied secret from clipboard previews.
                            clip.description.extras = PersistableBundle().apply {
                                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                            }
                        }
                        clipboard.setClipEntry(ClipEntry(clip))
                    }
                },
            ) {
                Icon(Icons.Outlined.ContentCopy, contentDescription = "复制 $label", tint = colors.accent)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RecoveryScreen(
    recovery: RecoveryState,
    activity: FragmentActivity,
    viewModel: MainViewModel,
    onMemberRescanned: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("密钥恢复引导", color = colors.textPrimary) },
                navigationIcon = {
                    IconButton(onClick = { viewModel.dismissRecovery() }) {
                        Icon(Icons.Outlined.Close, contentDescription = "关闭", tint = colors.textPrimary)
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
                .padding(22.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(68.dp)
                    .clip(RoundedCornerShape(22.dp))
                    .background(colors.dangerSoft),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Outlined.Warning,
                    contentDescription = null,
                    tint = colors.danger,
                    modifier = Modifier.size(36.dp),
                )
            }
            Spacer(Modifier.height(18.dp))
            Text("硬件密钥已失效", style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary)
            Spacer(Modifier.height(8.dp))
            Text(recovery.message, style = MaterialTheme.typography.bodyMedium, color = colors.textSecondary)
            Spacer(Modifier.height(8.dp))
            Text(recovery.origin, style = MonoNumeric.copy(fontSize = 13.sp), color = colors.accent)
            Spacer(Modifier.height(20.dp))

            if (recovery.role == SiteRole.ADMIN) {
                RecoveryStep("1", "点下方按钮重新生成该站点的 P-256 管理员密钥（新 kid）。")
                RecoveryStep("2", "在 Cloudflare 用新公钥替换 SCANLATCH_ADMIN_KEYS。")
                RecoveryStep("3", "同时轮换 SCANLATCH_SESSION_SECRET，立即作废旧手机签发的全部浏览器会话。")
                RecoveryStep("4", "返回管理后台，核查已授权成员并吊销可疑设备。")
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = {
                        if (!BiometricGate.isBiometricAvailable(activity)) {
                            viewModel.setNotice("本机未设置锁屏或强生物识别（指纹/面部），无法重置受生物识别保护的管理员密钥")
                            return@Button
                        }
                        BiometricGate.authenticate(
                            activity = activity,
                            title = "重置管理员密钥",
                            subtitle = "验证身份后生成新的硬件密钥；旧公钥将立即失效",
                            onSuccess = { viewModel.resetAdminKey(recovery.origin) },
                            onError = { viewModel.setNotice(it) },
                        )
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    Icon(Icons.Outlined.Lock, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("重新生成管理员密钥", fontWeight = FontWeight.Bold)
                }
            } else {
                RecoveryStep("1", "移除本机已失效的成员站点绑定。")
                RecoveryStep("2", "重新扫描站点网页二维码，走首次信任（TOFU）流程提交新申请。")
                RecoveryStep("3", "管理员核对新的设备短指纹后批准，即可继续使用。")
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = {
                        viewModel.removeMemberSite(recovery.origin)
                        onMemberRescanned()
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    Text("移除失效站点并重新扫码", fontWeight = FontWeight.Bold)
                }
            }
            Spacer(Modifier.height(12.dp))
            OutlinedButton(
                onClick = { viewModel.dismissRecovery() },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Text("返回首页")
            }
        }
    }
}

@Composable
private fun RecoveryStep(number: String, text: String) {
    val colors = LocalScanLatchColors.current
    Row(
        modifier = Modifier.padding(vertical = 5.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Box(
            modifier = Modifier
                .size(24.dp)
                .clip(CircleShape)
                .background(colors.accentSoft),
            contentAlignment = Alignment.Center,
        ) {
            Text(number, style = MaterialTheme.typography.labelMedium, color = colors.accent, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.width(10.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium, color = colors.textPrimary)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AdminSiteScreen(
    origin: String,
    viewModel: MainViewModel,
    activity: FragmentActivity,
    data: AdminListData?,
    onBack: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    val sites by viewModel.sites.collectAsStateWithLifecycle()
    val loading by viewModel.adminLoading.collectAsStateWithLifecycle()
    val error by viewModel.adminError.collectAsStateWithLifecycle()
    val site = sites.firstOrNull { it.origin == origin }
    var tab by remember(origin) { mutableStateOf(0) }
    var approveTarget by remember { mutableStateOf<PendingRequest?>(null) }
    var renewTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var revokeTarget by remember { mutableStateOf<GrantInfo?>(null) }

    LaunchedEffect(origin) { viewModel.loadAdminData(origin) }

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = origin,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "管理员后台 · ${site?.kid ?: ""}",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回", tint = colors.textPrimary)
                    }
                },
                actions = {
                    IconButton(onClick = { viewModel.loadAdminData(origin) }) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "刷新", tint = colors.textPrimary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = colors.background),
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            TabRow(
                selectedTabIndex = tab,
                containerColor = colors.background,
                contentColor = colors.accent,
            ) {
                listOf("待审批", "已授权", "审计").forEachIndexed { index, label ->
                    Tab(
                        selected = tab == index,
                        onClick = { tab = index },
                        text = {
                            Text(
                                text = if (index == 0 && (data?.pendingCount ?: 0) > 0) "$label · ${data?.pendingCount}" else label,
                                fontWeight = if (tab == index) FontWeight.Bold else FontWeight.Medium,
                            )
                        },
                        selectedContentColor = colors.accent,
                        unselectedContentColor = colors.textSecondary,
                    )
                }
            }

            if (error != null) {
                Card(
                    shape = RoundedCornerShape(0.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.dangerSoft),
                ) {
                    Text(
                        text = error ?: "",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 20.dp, vertical = 10.dp),
                    )
                }
            }

            when {
                data == null && loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = colors.accent)
                }

                data == null -> Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(28.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text("暂时无法读取后台数据", style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = error ?: "请检查网络后重试。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary,
                    )
                    Spacer(Modifier.height(16.dp))
                    Button(onClick = { viewModel.loadAdminData(origin) }) { Text("重试") }
                }

                tab == 0 -> PendingTab(
                    data = data,
                    onApprove = { approveTarget = it },
                    onReject = { target ->
                        gatedAdminAction(activity, viewModel, origin, "拒绝访问申请", "确认拒绝短指纹 ${target.fingerprint} 的申请") {
                            viewModel.decide(origin, target.deviceId, "reject", null)
                        }
                    },
                    onBlock = { target ->
                        gatedAdminAction(activity, viewModel, origin, "拉黑访问申请", "确认拉黑短指纹 ${target.fingerprint}，并吊销其现有会话") {
                            viewModel.decide(origin, target.deviceId, "block", null)
                        }
                    },
                )

                tab == 1 -> GrantsTab(
                    data = data,
                    now = viewModel.calibratedNow(),
                    onRenew = { renewTarget = it },
                    onRevoke = { revokeTarget = it },
                )

                else -> AuditTab(data)
            }
        }
    }

    approveTarget?.let { target ->
        DurationPickerDialog(
            title = "批准访问 · 选择有效期",
            onDismiss = { approveTarget = null },
            onSelect = { label, durationMs ->
                approveTarget = null
                gatedAdminAction(activity, viewModel, origin, "批准访问申请", "确认批准 ${target.fingerprint}（$label）") {
                    viewModel.decide(origin, target.deviceId, "approve", durationMs)
                }
            },
        )
    }

    renewTarget?.let { grant ->
        DurationPickerDialog(
            title = "续期 · 选择新的有效期",
            onDismiss = { renewTarget = null },
            onSelect = { label, durationMs ->
                renewTarget = null
                gatedAdminAction(activity, viewModel, origin, "续期设备授权", "确认将 ${grant.fingerprint} 的授权续期为 $label") {
                    viewModel.renew(origin, grant.deviceId, durationMs)
                }
            },
        )
    }

    revokeTarget?.let { grant ->
        AlertDialog(
            onDismissRequest = { revokeTarget = null },
            title = { Text("即时吊销设备") },
            text = {
                Text("将立刻吊销 ${grant.fingerprint} 的授权、递增 grant_version，并踢出该设备的全部浏览器会话。此操作不可撤销，是否继续？")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        revokeTarget = null
                        gatedAdminAction(activity, viewModel, origin, "吊销设备授权", "确认立即吊销 ${grant.fingerprint}") {
                            viewModel.revoke(origin, grant.deviceId)
                        }
                    },
                ) {
                    Text("确认吊销", color = colors.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { revokeTarget = null }) { Text("取消") }
            },
        )
    }
}

/**
 * Admin keys are generated with setUserAuthenticationRequired(true), so the
 * signature itself is gated by BiometricPrompt.CryptoObject inside the API call.
 * Legacy keys created before that binding still get a UI confirmation prompt.
 */
private fun gatedAdminAction(
    activity: FragmentActivity,
    viewModel: MainViewModel,
    origin: String,
    title: String,
    subtitle: String,
    onConfirmed: () -> Unit,
) {
    if (viewModel.isHardwareBiometricBound(origin)) {
        onConfirmed()
        return
    }
    withBiometric(activity, title, subtitle, viewModel, onConfirmed)
}

private fun withBiometric(
    activity: FragmentActivity,
    title: String,
    subtitle: String,
    viewModel: MainViewModel,
    onConfirmed: () -> Unit,
) {
    if (!BiometricGate.isAvailable(activity)) {
        viewModel.setNotice("本机未设置强生物识别或设备凭据，无法执行此高危操作")
        return
    }
    BiometricGate.authenticate(
        activity = activity,
        title = title,
        subtitle = subtitle,
        onSuccess = onConfirmed,
        onError = { viewModel.setNotice(it) },
    )
}

@Composable
private fun PendingTab(
    data: AdminListData,
    onApprove: (PendingRequest) -> Unit,
    onReject: (PendingRequest) -> Unit,
    onBlock: (PendingRequest) -> Unit,
) {
    val colors = LocalScanLatchColors.current
    if (data.pending.isEmpty()) {
        EmptyTab("暂无待审批申请", "新成员在 multi 模式下扫码提交申请后，会出现在这里。")
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(data.pending, key = { it.deviceId }) { item ->
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = colors.card),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.Top) {
                        Text(
                            text = item.remark.ifBlank { "（无备注）" },
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = formatTime(item.createdAt),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "短指纹 ${item.fingerprint}",
                        style = MonoNumeric.copy(fontSize = 14.sp),
                        color = colors.accent,
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = "申请 IP：${item.clientIp.ifBlank { "未知" }} · 设备 ${item.deviceId.take(10)}…",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                    Spacer(Modifier.height(13.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onApprove(item) },
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 4.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                        ) { Text("批准") }
                        OutlinedButton(
                            onClick = { onReject(item) },
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 4.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) { Text("拒绝") }
                        OutlinedButton(
                            onClick = { onBlock(item) },
                            modifier = Modifier
                                .weight(1f)
                                .height(42.dp),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 4.dp),
                            border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.45f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger),
                        ) { Text("拉黑") }
                    }
                }
            }
        }
    }
}

@Composable
private fun GrantsTab(
    data: AdminListData,
    now: Long,
    onRenew: (GrantInfo) -> Unit,
    onRevoke: (GrantInfo) -> Unit,
) {
    val colors = LocalScanLatchColors.current
    if (data.grants.isEmpty()) {
        EmptyTab("暂无已授权成员", "批准一个成员申请后，其授权状态、有效期与吊销操作会显示在这里。")
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(data.grants, key = { it.deviceId }) { grant ->
            val active = grant.status == "active"
            val expired = active && grant.expiresAt != null && grant.expiresAt <= now
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = colors.card),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.Top) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = grant.remark.ifBlank { "（无备注）" },
                                style = MaterialTheme.typography.titleMedium,
                                color = colors.textPrimary,
                            )
                            Spacer(Modifier.height(5.dp))
                            Text(
                                text = "短指纹 ${grant.fingerprint}",
                                style = MonoNumeric.copy(fontSize = 13.sp),
                                color = colors.accent,
                            )
                            Spacer(Modifier.height(3.dp))
                            Text(
                                text = "v${grant.grantVersion} · 批准人 ${grant.grantedByKid}",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                            )
                        }
                        StatusPill(status = grant.status, expired = expired)
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "有效期：${formatRemaining(grant.expiresAt, now)}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textPrimary,
                    )
                    if (active) {
                        Spacer(Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { onRenew(grant) },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(42.dp),
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, colors.border),
                            ) { Text("续期") }
                            Button(
                                onClick = { onRevoke(grant) },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(42.dp),
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.danger,
                                    contentColor = Color.White,
                                ),
                            ) { Text("即时吊销") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatusPill(status: String, expired: Boolean) {
    val colors = LocalScanLatchColors.current
    val (label, color) = when {
        status == "active" && expired -> "已过期" to colors.warning
        status == "active" -> "有效" to colors.accent
        status == "revoked" -> "已吊销" to colors.danger
        status == "blocked" -> "已拉黑" to colors.danger
        else -> status to colors.textSecondary
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = color, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun AuditTab(data: AdminListData) {
    val colors = LocalScanLatchColors.current
    if (data.audit.isEmpty()) {
        EmptyTab("暂无审计事件", "登录、申请、审批与吊销都会以只追加方式记录在这里。")
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items(data.audit, key = { it.id }) { event ->
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = colors.card),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(colors.accentSoft)
                                .padding(horizontal = 8.dp, vertical = 3.dp),
                        ) {
                            Text(
                                text = auditLabel(event.eventType),
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.accent,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        Text(
                            text = formatDateTime(event.createdAt),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "操作者：${event.actorId.ifBlank { "—" }}　对象：${event.targetId.ifBlank { "—" }}",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textPrimary,
                    )
                    if (event.clientIp.isNotBlank()) {
                        Text(
                            text = "IP：${event.clientIp}",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                    }
                    if (event.detail.isNotBlank() && event.detail != "{}") {
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = event.detail,
                            style = MonoNumeric.copy(fontSize = 11.sp, lineHeight = 16.sp),
                            color = colors.textSecondary,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyTab(title: String, subtitle: String) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(30.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
        Spacer(Modifier.height(8.dp))
        Text(subtitle, style = MaterialTheme.typography.bodyMedium, color = colors.textSecondary)
    }
}

@Composable
private fun DurationPickerDialog(
    title: String,
    onDismiss: () -> Unit,
    onSelect: (label: String, durationMs: Long?) -> Unit,
) {
    val colors = LocalScanLatchColors.current
    val choices: List<Pair<String, Long?>> = listOf(
        "1 小时" to 60L * 60L * 1000L,
        "24 小时" to 24L * 60L * 60L * 1000L,
        "7 天" to 7L * 24L * 60L * 60L * 1000L,
        "30 天" to 30L * 24L * 60L * 60L * 1000L,
        "永久" to null,
    )
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                choices.forEach { (label, duration) ->
                    TextButton(
                        onClick = { onSelect(label, duration) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = label,
                            color = if (duration == null) colors.warning else colors.accent,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (duration == null) {
                        Text(
                            text = "永久授权不会自动过期，仅建议对高度可信设备使用。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}

private fun auditLabel(eventType: String): String = when (eventType) {
    "challenge_issued" -> "扫码挑战"
    "approval_submitted" -> "登录批准"
    "access_applied" -> "访问申请"
    "grant_decided" -> "授权决策"
    "session_issued" -> "会话签发"
    "session_revoked" -> "会话吊销"
    else -> eventType
}

/**
 * Dynamically toggles FLAG_SECURE on the hosting window while [enabled] is true
 * (one-time SCANLATCH_SESSION_SECRET panel, login approval / TOFU screens) and
 * clears it when the screen leaves composition.
 */
@Composable
fun SecureScreenFlag(enabled: Boolean) {
    val context = LocalContext.current
    val activity = remember(context) { context.findFragmentActivity() }
    DisposableEffect(enabled, activity) {
        val window = activity?.window
        if (window != null && enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            if (window != null && enabled) {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
}

private fun Context.findFragmentActivity(): FragmentActivity? {
    var current: Context? = this
    while (current != null) {
        if (current is FragmentActivity) return current
        current = (current as? ContextWrapper)?.baseContext
    }
    return null
}

private fun formatTime(timestamp: Long): String {
    if (timestamp <= 0L) return "—"
    return SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date(timestamp))
}

private fun formatDateTime(timestamp: Long): String {
    if (timestamp <= 0L) return "—"
    return SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()).format(Date(timestamp))
}

private fun formatRemaining(expiresAt: Long?, now: Long): String {
    if (expiresAt == null) return "永久"
    val delta = expiresAt - now
    if (delta <= 0L) return "已过期"
    val minutes = delta / 60_000L
    val hours = minutes / 60L
    val days = hours / 24L
    return when {
        days > 0L -> "${days} 天 ${hours % 24L} 小时"
        hours > 0L -> "${hours} 小时 ${minutes % 60L} 分钟"
        else -> "${maxOf(1L, minutes)} 分钟"
    }
}

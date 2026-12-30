package com.scanlatch.app.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.basicMarquee
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.rememberLazyListState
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
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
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
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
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
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.scanlatch.app.R
import com.scanlatch.app.data.AdminListData
import com.scanlatch.app.data.AdminSetup
import com.scanlatch.app.data.AuditEvent
import com.scanlatch.app.data.GrantInfo
import com.scanlatch.app.data.OnlineSession
import com.scanlatch.app.data.OriginNormalizer
import com.scanlatch.app.data.PendingRequest
import com.scanlatch.app.data.PolicyTemplate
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
    data object PairingHelper : Screen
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
    // App-level lock: locked on cold start and after every ON_STOP; one
    // BiometricPrompt unlocks the app. While unlocked, read calls (admin list,
    // badge refresh, tab loads) never prompt — only write actions do.
    var locked by rememberSaveable { mutableStateOf(true) }
    var unlocking by remember { mutableStateOf(false) }
    var autoPromptBlocked by remember { mutableStateOf(false) }
    // The one-time SCANLATCH_SESSION_SECRET stays in memory while the lock screen
    // is shown: keep FLAG_SECURE on at the root, not only while the panel composes.
    SecureScreenFlag(setup != null)

    val requestUnlock: () -> Unit = {
        if (!unlocking) {
            if (!BiometricGate.isAvailable(activity)) {
                locked = false
                viewModel.setNotice("本机未设置锁屏或生物识别，未启用应用锁")
            } else {
                unlocking = true
                BiometricGate.authenticate(
                    activity = activity,
                    title = "解锁扫闩",
                    subtitle = "验证身份后进入应用",
                    onSuccess = {
                        unlocking = false
                        autoPromptBlocked = false
                        locked = false
                    },
                    onError = { message ->
                        unlocking = false
                        autoPromptBlocked = true
                        if (message != "已取消身份验证") viewModel.setNotice(message)
                    },
                )
            }
        }
    }

    // Quick Settings tile / launcher shortcut: open the scanner once per request.
    val scannerRequest by viewModel.scannerRequest.collectAsStateWithLifecycle()
    LaunchedEffect(scannerRequest, locked) {
        if (!locked && scannerRequest > 0) {
            viewModel.consumeScannerRequest()
            scannerOpen = true
        }
    }
    // Deep links from Intents wait for the app lock; they are never probed early.
    val pendingDeepLink by viewModel.pendingDeepLink.collectAsStateWithLifecycle()
    LaunchedEffect(pendingDeepLink, locked) {
        if (!locked && pendingDeepLink != null) {
            scannerOpen = false
            val link = viewModel.consumePendingDeepLink() ?: return@LaunchedEffect
            viewModel.handleDeepLink(link.v, link.origin, link.sid, link.code, link.exp)
        }
    }
    // App-launch member sync: one silent /member/status pass per process once
    // the app lock opens. Hardware-bound member keys are skipped so launch never
    // chains BiometricPrompt dialogs (they refresh on explicit gestures).
    LaunchedEffect(locked) {
        if (!locked) viewModel.refreshMemberStatusesOnLaunch()
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_STOP -> {
                    // BiometricPrompt / camera permission / keyguard confirm all fire
                    // ON_STOP while their system dialog is on screen. Only a real
                    // background stop (or a rotation that is recreating the activity)
                    // locks the app.
                    if (!unlocking && !ActiveSystemPrompt.isActive && !activity.isChangingConfigurations) {
                        locked = true
                        autoPromptBlocked = false
                    }
                }
                Lifecycle.Event.ON_RESUME -> {
                    if (locked && !unlocking && !autoPromptBlocked) requestUnlock()
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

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

    // System back / predictive back mirrors the in-app back stack level by level.
    // Only the plain home screen (no overlay) lets the system exit the app.
    val backConsumed = locked || setup != null || recovery != null ||
        scanState !is ScanUiState.Idle || screen !is Screen.Home || scannerOpen
    BackHandler(enabled = backConsumed) {
        when {
            locked -> Unit
            scannerOpen -> scannerOpen = false
            scanState !is ScanUiState.Idle -> viewModel.clearScan()
            setup != null -> {
                viewModel.clearSetup()
                screen = Screen.Home
            }
            recovery != null -> viewModel.dismissRecovery()
            screen is Screen.AddSite || screen is Screen.AdminDetail || screen is Screen.PairingHelper -> screen = Screen.Home
            else -> Unit
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background),
    ) {
        if (locked) {
            AppLockScreen(onUnlock = {
                autoPromptBlocked = false
                requestUnlock()
            })
        } else when {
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
                onOpenPairing = { screen = Screen.PairingHelper },
            )

            screen is Screen.PairingHelper -> PairingHelperScreen(
                viewModel = viewModel,
                onBack = { screen = Screen.Home },
            )

            else -> HomeScreen(
                activity = activity,
                viewModel = viewModel,
                sites = sites,
                refreshing = refreshing,
                storeError = storeError,
                onDismissStoreError = { viewModel.clearStoreError() },
                onScan = { scannerOpen = true },
                onAddSite = { screen = Screen.AddSite },
                onOpenAdmin = { origin -> screen = Screen.AdminDetail(origin) },
                onRefresh = { viewModel.refreshAdminBadges() },
                onTogglePin = { origin -> viewModel.togglePinned(origin) },
            )
        }
    }

    if (scannerOpen && !locked) {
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

@Composable
private fun AppLockScreen(onUnlock: () -> Unit) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(
            painter = painterResource(R.drawable.ic_brand_mark),
            contentDescription = null,
            modifier = Modifier.size(56.dp),
        )
        Spacer(Modifier.height(18.dp))
        Text("已锁定", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
        Spacer(Modifier.height(18.dp))
        Button(
            onClick = onUnlock,
            modifier = Modifier.height(52.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
        ) {
            Icon(Icons.Outlined.Lock, contentDescription = null)
            Spacer(Modifier.width(8.dp))
            Text("生物识别解锁", fontWeight = FontWeight.Bold)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HomeScreen(
    activity: FragmentActivity,
    viewModel: MainViewModel,
    sites: List<SiteRecord>,
    refreshing: Boolean,
    storeError: String?,
    onDismissStoreError: () -> Unit,
    onScan: () -> Unit,
    onAddSite: () -> Unit,
    onOpenAdmin: (String) -> Unit,
    onRefresh: () -> Unit,
    onTogglePin: (String) -> Unit = {},
) {
    val colors = LocalScanLatchColors.current
    val scope = rememberCoroutineScope()
    var memberDetailTarget by remember { mutableStateOf<SiteRecord?>(null) }
    var memberRemoveTarget by remember { mutableStateOf<SiteRecord?>(null) }
    var memberUnreachable by remember { mutableStateOf<Pair<String, String>?>(null) }
    var memberLeaving by remember { mutableStateOf(false) }
    val pullState = rememberPullToRefreshState()
    // Home-only site search: newest first, filtered live by name / origin / fingerprint.
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    val searchFocus = remember { FocusRequester() }
    val orderedSites = remember(sites) { sortSitesByAddedAtDesc(sites) }
    val visibleSites = remember(orderedSites, searchQuery) { filterSites(orderedSites, searchQuery) }
    LaunchedEffect(searchOpen) {
        if (searchOpen) searchFocus.requestFocus()
    }
    // System back collapses + clears the search first; only an empty home exits.
    BackHandler(enabled = searchOpen) {
        searchOpen = false
        searchQuery = ""
    }
    fun startMemberLeave(origin: String) {
        if (memberLeaving) return
        memberLeaving = true
        scope.launch {
            // Unreachable also carries terminal identity/domain rejections
            // (rotated key, changed origin, access denied): the biometric
            // local-only dialog below is the only way out of that dead end.
            when (val result = viewModel.leaveMemberSite(origin)) {
                is MemberLeaveResult.Left -> memberLeaving = false
                is MemberLeaveResult.Unreachable -> {
                    memberLeaving = false
                    memberUnreachable = origin to result.message
                }
                is MemberLeaveResult.Failed -> {
                    memberLeaving = false
                    viewModel.setNotice(result.message)
                }
            }
        }
    }
    // No auto-refresh on composition: refresh happens only on explicit user gestures.
    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    if (searchOpen) {
                        OutlinedTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            modifier = Modifier
                                .fillMaxWidth()
                                .focusRequester(searchFocus),
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyMedium,
                            placeholder = {
                                Text(
                                    text = "搜索站点名称 / 地址 / 指纹",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = colors.textSecondary,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Clip,
                                    modifier = Modifier.basicMarquee(),
                                )
                            },
                            leadingIcon = {
                                Icon(Icons.Outlined.Search, contentDescription = null, tint = colors.textSecondary)
                            },
                            trailingIcon = {
                                if (searchQuery.isNotEmpty()) {
                                    IconButton(onClick = { searchQuery = "" }) {
                                        Icon(Icons.Outlined.Close, contentDescription = "清空搜索", tint = colors.textSecondary)
                                    }
                                }
                            },
                            shape = RoundedCornerShape(14.dp),
                        )
                    } else {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Image(
                                painter = painterResource(R.drawable.ic_brand_mark),
                                contentDescription = "扫闩 ScanLatch",
                                modifier = Modifier.size(30.dp),
                            )
                            Spacer(Modifier.width(9.dp))
                            Text(
                                text = "扫闩 ScanLatch",
                                style = MaterialTheme.typography.headlineSmall,
                                color = colors.textPrimary,
                            )
                        }
                    }
                },
                actions = {
                    if (!searchOpen) {
                        IconButton(onClick = {
                            searchQuery = ""
                            searchOpen = true
                        }) {
                            Icon(Icons.Outlined.Search, contentDescription = "搜索站点", tint = colors.textPrimary)
                        }
                    }
                    IconButton(onClick = onRefresh, enabled = !refreshing) {
                        Icon(Icons.Outlined.Refresh, contentDescription = "刷新待审红点", tint = colors.textPrimary)
                    }
                    if (searchOpen) {
                        IconButton(onClick = {
                            searchOpen = false
                            searchQuery = ""
                        }) {
                            Icon(Icons.Outlined.Close, contentDescription = "关闭搜索", tint = colors.textPrimary)
                        }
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
                state = pullState,
                indicator = {
                    // Override the Material 3 default lavender/pink container with
                    // the ScanLatch palette: white card + brand blue spinner (dark:
                    // deep navy card + bright blue spinner).
                    PullToRefreshDefaults.Indicator(
                        state = pullState,
                        isRefreshing = refreshing,
                        modifier = Modifier.align(Alignment.TopCenter),
                        containerColor = colors.card,
                        color = colors.accent,
                    )
                },
            ) {
                if (sites.isEmpty()) {
                    EmptyHome()
                } else if (visibleSites.isEmpty()) {
                    SearchEmpty()
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 14.dp, bottom = 28.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        items(visibleSites, key = { it.origin }) { site ->
                            SiteCard(
                                site = site,
                                onOpenAdmin = onOpenAdmin,
                                onOpenMember = { memberDetailTarget = it },
                                onTogglePin = onTogglePin,
                            )
                        }
                    }
                }
            }
        }
    }

    memberDetailTarget?.let { target ->
        val current = sites.firstOrNull { it.origin == target.origin } ?: target
        val status = current.memberStatus.ifBlank { if (current.pending) "pending" else "" }
        // Entering the detail view is an explicit gesture: sync the member state
        // (for hardware-bound keys this is where the BiometricPrompt may appear).
        LaunchedEffect(current.origin) { viewModel.refreshMemberStatusOnDemand(current.origin) }
        AlertDialog(
            onDismissRequest = { memberDetailTarget = null },
            title = { DialogTitle("成员站点") },
            text = {
                Column {
                    DialogBodyText(resolveSiteName(current.origin, current))
                    Spacer(Modifier.height(4.dp))
                    DialogHintText(current.origin)
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RoleBadge(role = SiteRole.MEMBER)
                        if (status.isNotBlank()) {
                            Spacer(Modifier.width(8.dp))
                            MemberStatusBadge(status)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    DialogBodyText("短指纹 ${current.fingerprint}")
                    if (status == "active") {
                        val template = current.memberPolicyName.ifBlank {
                            current.memberPolicyId.ifBlank { "默认（v1 兼容）" }
                        }
                        DialogBodyText("权限模板：$template")
                        DialogBodyText("有效期：${formatRemaining(current.memberExpiresAt, viewModel.calibratedNow(current.origin))}")
                    }
                    Spacer(Modifier.height(8.dp))
                    DialogHintText(memberStatusHint(status))
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = { viewModel.refreshMemberStatusOnDemand(current.origin) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, colors.border),
                    ) {
                        Icon(Icons.Outlined.Refresh, contentDescription = null, tint = colors.accent)
                        Spacer(Modifier.width(6.dp))
                        Text("刷新状态")
                    }
                }
            },
            confirmButton = {
                DialogDangerButton(
                    text = "移除站点",
                    onClick = {
                        memberDetailTarget = null
                        memberRemoveTarget = current
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "关闭", onClick = { memberDetailTarget = null })
            },
        )
    }

    memberRemoveTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { if (!memberLeaving) memberRemoveTarget = null },
            title = { DialogTitle("移除站点") },
            text = {
                Column {
                    DialogBodyText("${resolveSiteName(target.origin, target)}\n${target.origin}")
                    Spacer(Modifier.height(8.dp))
                    DialogHintText("确认后将先验证本机身份：验证通过会通知站点退出或撤回申请，并删除本机记录与该站密钥。")
                }
            },
            confirmButton = {
                DialogDangerButton(
                    text = if (memberLeaving) "移除中…" else "移除",
                    enabled = !memberLeaving,
                    onClick = {
                        memberRemoveTarget = null
                        if (viewModel.isHardwareBiometricBound(target.origin)) {
                            // Hardware-bound key: the member/leave signature itself
                            // shows exactly one BiometricPrompt.
                            startMemberLeave(target.origin)
                        } else {
                            withBiometric(
                                activity,
                                "移除站点",
                                biometricSubtitle("移除站点", resolveSiteName(target.origin, target)),
                                viewModel,
                            ) { startMemberLeave(target.origin) }
                        }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(
                    text = "取消",
                    enabled = !memberLeaving,
                    onClick = { memberRemoveTarget = null },
                )
            },
        )
    }

    memberUnreachable?.let { pair ->
        val origin = pair.first
        val reason = pair.second
        val label = resolveSiteName(origin, sites.firstOrNull { it.origin == origin })
        AlertDialog(
            onDismissRequest = { memberUnreachable = null },
            title = { DialogTitle("无法在站点侧撤销") },
            text = {
                Column {
                    DialogBodyText("站点未能确认撤销，是否仅删除本机记录？")
                    Spacer(Modifier.height(8.dp))
                    DialogHintText("（$reason）\n远端未能同步撤销：站点侧的授权或申请仍然有效，仅删除本机记录不会撤销它们。")
                }
            },
            confirmButton = {
                DialogDangerButton(
                    text = "仅删除本机记录",
                    onClick = {
                        memberUnreachable = null
                        // Local-only fallback: an explicit system identity check is
                        // always required (no signing happens on this path).
                        withBiometric(
                            activity,
                            "仅删除本机记录",
                            biometricSubtitle("仅删除本机记录", label),
                            viewModel,
                        ) { viewModel.deleteLocalSiteOnly(origin) }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { memberUnreachable = null })
            },
        )
    }
}

@Composable
private fun SearchEmpty() {
    val colors = LocalScanLatchColors.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(32.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = "未找到匹配站点",
            style = MaterialTheme.typography.bodyMedium,
            color = colors.textSecondary,
        )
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
        Image(
            painter = painterResource(R.drawable.ic_brand_mark),
            contentDescription = null,
            modifier = Modifier.size(56.dp),
        )
        Spacer(Modifier.height(14.dp))
        Text("暂无站点，点右上角添加", style = MaterialTheme.typography.bodyMedium, color = colors.textSecondary)
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun SiteCard(
    site: SiteRecord,
    onOpenAdmin: (String) -> Unit,
    onOpenMember: (SiteRecord) -> Unit,
    onTogglePin: (String) -> Unit = {},
) {
    val colors = LocalScanLatchColors.current
    val displayName = resolveSiteName(site.origin, site)
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable {
                if (site.role == SiteRole.ADMIN) onOpenAdmin(site.origin) else onOpenMember(site)
            },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = colors.card),
        border = BorderStroke(1.dp, colors.border),
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = displayName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = colors.textPrimary,
                        maxLines = 1,
                        modifier = Modifier
                            .fillMaxWidth()
                            .basicMarquee(),
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = site.origin,
                        style = MonoNumeric.copy(fontSize = 12.sp),
                        color = colors.textSecondary,
                        maxLines = 1,
                        modifier = Modifier
                            .fillMaxWidth()
                            .basicMarquee(),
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
                if (site.role == SiteRole.MEMBER) {
                    val status = site.memberStatus.ifBlank { if (site.pending) "pending" else "" }
                    if (status.isNotBlank()) {
                        Spacer(Modifier.width(8.dp))
                        MemberStatusBadge(status)
                    }
                }
                Spacer(Modifier.weight(1f))
                if (site.pinned) {
                    Text(
                        text = "已置顶",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.accent,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.width(6.dp))
                }
                TextButton(
                    onClick = { onTogglePin(site.origin) },
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                ) {
                    Text(
                        text = if (site.pinned) "取消置顶" else "置顶",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.textSecondary,
                    )
                }
                if (site.role == SiteRole.ADMIN) {
                    Icon(
                        imageVector = Icons.Outlined.ChevronRight,
                        contentDescription = "进入管理后台",
                        tint = colors.textSecondary,
                    )
                } else {
                    Text(
                        text = "移除",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.danger,
                        fontWeight = FontWeight.SemiBold,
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

@Composable
private fun MemberStatusBadge(status: String) {
    val colors = LocalScanLatchColors.current
    val color = when (status) {
        "active" -> colors.accent
        "pending" -> colors.warning
        "rejected", "revoked", "blocked" -> colors.danger
        else -> colors.textSecondary
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.12f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    ) {
        Text(
            text = memberStatusLabel(status),
            style = MaterialTheme.typography.labelMedium,
            color = color,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AddSiteScreen(
    activity: FragmentActivity,
    viewModel: MainViewModel,
    onBack: () -> Unit,
    onOpenPairing: () -> Unit = {},
) {
    val colors = LocalScanLatchColors.current
    var input by remember { mutableStateOf("") }
    var nameInput by remember { mutableStateOf("") }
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
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                label = { Text("站点地址") },
                placeholder = { Text("https://panel.example.com") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Next),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            if (input.isNotBlank() && normalized == null) {
                Spacer(Modifier.height(6.dp))
                Text("仅支持 https:// 站点地址", style = MaterialTheme.typography.bodySmall, color = colors.danger)
            }
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = nameInput,
                onValueChange = { nameInput = filterSiteNameInput(it) },
                label = { Text("站点名称（可选）") },
                placeholder = { Text("例如：生产后台") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(22.dp))
            Button(
                onClick = {
                    val origin = normalized ?: return@Button
                    if (!BiometricGate.isAvailable(activity)) {
                        viewModel.setNotice("本机未设置锁屏或生物识别，无法生成管理员密钥")
                        return@Button
                    }
                    val siteLabel = sanitizeSiteNameInput(nameInput).ifBlank { originHost(origin) }
                    BiometricGate.authenticate(
                        activity = activity,
                        title = "生成管理员密钥",
                        subtitle = biometricSubtitle("生成管理员密钥", siteLabel),
                        onSuccess = { viewModel.addAdminSite(origin, nameInput) },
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
                Text("生成管理员密钥", fontWeight = FontWeight.Bold)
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
            Spacer(Modifier.height(10.dp))
            TextButton(
                onClick = onOpenPairing,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("备用管理员配对助手", color = colors.textSecondary)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SetupPanelScreen(setup: AdminSetup, onDone: () -> Unit) {
    val colors = LocalScanLatchColors.current
    var confirmExit by remember { mutableStateOf(false) }
    // System back asks for the same one-time-secret confirmation as the top-bar back arrow.
    BackHandler { confirmExit = true }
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
                text = "复制到 Cloudflare。SCANLATCH_SESSION_SECRET 仅显示一次。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(12.dp))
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
                    text = "请勿泄露 SESSION_SECRET；D1 请勿开启读副本。",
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
                Text("已保存，完成", fontWeight = FontWeight.Bold)
            }
        }
    }
    if (confirmExit) {
        AlertDialog(
            onDismissRequest = { confirmExit = false },
            title = { DialogTitle("关闭配置面板？") },
            text = {
                DialogBodyText("SCANLATCH_SESSION_SECRET 仅显示一次，关闭后无法再次查看。")
            },
            confirmButton = {
                DialogDangerButton(
                    text = "我已保存，关闭",
                    onClick = {
                        confirmExit = false
                        onDone()
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "返回查看", onClick = { confirmExit = false })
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
                Text(
                    text = "重置后请更新 SCANLATCH_ADMIN_KEYS 并轮换 SCANLATCH_SESSION_SECRET。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = {
                        if (!BiometricGate.isAvailable(activity)) {
                            viewModel.setNotice("本机未设置锁屏或生物识别，无法重置管理员密钥")
                            return@Button
                        }
                        BiometricGate.authenticate(
                            activity = activity,
                            title = "重置管理员密钥",
                            subtitle = biometricSubtitle(
                                "重置管理员密钥",
                                resolveSiteName(recovery.origin, viewModel.sites.value.firstOrNull { it.origin == recovery.origin }),
                            ),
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
                Text(
                    text = "移除后重新扫码提交申请。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                Spacer(Modifier.height(18.dp))
                Button(
                    onClick = {
                        val siteLabel = resolveSiteName(
                            recovery.origin,
                            viewModel.sites.value.firstOrNull { it.origin == recovery.origin },
                        )
                        // The member key is already broken here, so no signed
                        // member/leave is possible: this is the local-only path
                        // and therefore always requires an explicit identity check.
                        withBiometric(
                            activity,
                            "移除站点",
                            biometricSubtitle("移除站点", siteLabel),
                            viewModel,
                        ) {
                            viewModel.deleteLocalSiteOnly(recovery.origin)
                            onMemberRescanned()
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
                ) {
                    Text("移除站点", fontWeight = FontWeight.Bold)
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

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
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
    val siteName = resolveSiteName(origin, site, data?.siteName ?: "")
    var tab by remember(origin) { mutableStateOf(0) }
    var approveTarget by remember { mutableStateOf<PendingRequest?>(null) }
    var pendingPolicyTarget by remember { mutableStateOf<PendingRequest?>(null) }
    var pendingPolicyId by remember { mutableStateOf<String?>(null) }
    var pendingPolicyProvided by remember { mutableStateOf(false) }
    var policyEditorOpen by remember { mutableStateOf(false) }
    var policyEditing by remember { mutableStateOf<PolicyTemplate?>(null) }
    var policyDeleteTarget by remember { mutableStateOf<PolicyTemplate?>(null) }
    var grantPolicyTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var revokeSessionTarget by remember { mutableStateOf<OnlineSession?>(null) }
    var revokeActorTarget by remember { mutableStateOf<String?>(null) }
    var renewTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var revokeTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var grantRemarkTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var grantDeleteTarget by remember { mutableStateOf<GrantInfo?>(null) }
    var renameOpen by remember { mutableStateOf(false) }
    var confirmPurge by remember { mutableStateOf(false) }
    var unreachableReason by remember { mutableStateOf<String?>(null) }
    var purging by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(origin) {
        viewModel.loadAdminData(origin)
        viewModel.resetAudit()
    }

    fun ensurePolicyTemplatesLoaded() {
        val s = viewModel.policyState.value[origin]
        if (s == null || (s.error != null && !s.loading)) viewModel.loadPolicies(origin)
    }

    // While a secondary panel/dialog is open, back closes it first (the root
    // BackHandler then handles the next press by returning to Screen.Home).
    val dialogOpen = approveTarget != null || pendingPolicyTarget != null || renewTarget != null || revokeTarget != null ||
        renameOpen || confirmPurge || unreachableReason != null || policyEditorOpen ||
        policyDeleteTarget != null || grantPolicyTarget != null || revokeSessionTarget != null || revokeActorTarget != null ||
        grantRemarkTarget != null || grantDeleteTarget != null
    BackHandler(enabled = dialogOpen) {
        approveTarget = null
        pendingPolicyTarget = null
        renewTarget = null
        revokeTarget = null
        grantRemarkTarget = null
        grantDeleteTarget = null
        renameOpen = false
        confirmPurge = false
        unreachableReason = null
        policyEditorOpen = false
        policyDeleteTarget = null
        grantPolicyTarget = null
        revokeSessionTarget = null
        revokeActorTarget = null
    }

    fun runPurge() {
        if (purging) return
        purging = true
        scope.launch {
            // Same fallback as startMemberLeave: a terminal auth/domain
            // rejection must still let the admin drop the local record.
            when (val result = viewModel.purgeAdminSite(origin)) {
                is PurgeResult.Purged -> {
                    purging = false
                    onBack()
                }
                is PurgeResult.Unreachable -> {
                    purging = false
                    unreachableReason = result.message
                }
                is PurgeResult.Failed -> {
                    purging = false
                    viewModel.setNotice(result.message)
                }
            }
        }
    }

    // single mode is admin-only: only sessions + audit remain. Prefer the
    // cached server mode so tabs never flash before admin_list arrives.
    val cachedMode = site?.mode?.takeIf { it == "single" || it == "multi" }
    val siteMode = data?.mode ?: cachedMode ?: "single"
    val tabs = if (siteMode == "single") {
        listOf("在线会话", "审计")
    } else {
        listOf("待审批", "已授权", "权限模板", "在线会话", "审计")
    }
    val safeTab = tab.coerceIn(0, tabs.lastIndex)
    LaunchedEffect(siteMode, tabs.size) {
        if (tab != safeTab) tab = safeTab
    }
    val tabKey = tabs[safeTab]
    val hasAdminData = data != null
    // Wait for admin_list (and its in-flight load) before the tab-driven reads,
    // otherwise a cache-hit first frame fires a second BiometricPrompt.
    LaunchedEffect(tabKey, origin, hasAdminData, loading) {
        if (hasAdminData && !loading) {
            when (tabKey) {
                "权限模板" -> viewModel.loadPolicies(origin)
                "在线会话" -> viewModel.loadSessions(origin)
                else -> Unit
            }
        }
    }
    val refreshCurrentTab: () -> Unit = {
        val hardwareBound = viewModel.isHardwareBiometricBound(origin)
        when (tabKey) {
            "权限模板", "在线会话" -> {
                if (hardwareBound) {
                    // One signed call per prompt: hardware-bound keys refresh
                    // only the tab's own endpoint.
                    if (tabKey == "权限模板") viewModel.loadPolicies(origin) else viewModel.loadSessions(origin)
                } else {
                    // loadAdminData flips adminLoading, so the tab LaunchedEffect
                    // reloads this tab's list once when it returns to false.
                    // Calling the tab loader here as well would fetch twice.
                    viewModel.loadAdminData(origin)
                }
            }
            "审计" -> {
                if (!hardwareBound) viewModel.loadAdminData(origin)
                viewModel.loadAudit(origin)
            }
            else -> viewModel.loadAdminData(origin)
        }
    }

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = siteName,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            maxLines = 1,
                            modifier = Modifier
                                .fillMaxWidth()
                                .basicMarquee(),
                        )
                        Text(
                            text = origin,
                            style = MonoNumeric.copy(fontSize = 11.sp),
                            color = colors.textSecondary,
                            maxLines = 1,
                            modifier = Modifier
                                .fillMaxWidth()
                                .basicMarquee(),
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回", tint = colors.textPrimary)
                    }
                },
                actions = {
                    IconButton(onClick = { renameOpen = true }) {
                        Icon(Icons.Outlined.Edit, contentDescription = "重命名站点", tint = colors.textPrimary)
                    }
                    IconButton(onClick = refreshCurrentTab) {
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
            val tabContent: @Composable () -> Unit = {
                tabs.forEachIndexed { index, label ->
                    Tab(
                        selected = safeTab == index,
                        onClick = { tab = index },
                        text = {
                            Text(
                                text = if (label == "待审批" && (data?.pendingCount ?: 0) > 0) "$label · ${data?.pendingCount}" else label,
                                fontWeight = if (safeTab == index) FontWeight.Bold else FontWeight.Medium,
                                fontSize = 13.sp,
                            )
                        },
                        selectedContentColor = colors.accent,
                        unselectedContentColor = colors.textSecondary,
                    )
                }
            }
            if (tabs.size > 3) {
                ScrollableTabRow(
                    selectedTabIndex = safeTab,
                    containerColor = colors.background,
                    contentColor = colors.accent,
                    edgePadding = 0.dp,
                ) { tabContent() }
            } else {
                TabRow(
                    selectedTabIndex = safeTab,
                    containerColor = colors.background,
                    contentColor = colors.accent,
                ) { tabContent() }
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

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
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
                        Text("无法读取后台数据", style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = error ?: "请检查网络。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.textSecondary,
                        )
                        Spacer(Modifier.height(16.dp))
                        Button(onClick = { viewModel.loadAdminData(origin) }) { Text("重试") }
                    }

                    tabKey == "待审批" -> PendingTab(
                        data = data,
                        onApprove = {
                            ensurePolicyTemplatesLoaded()
                            pendingPolicyTarget = it
                        },
                        onReject = { target ->
                            gatedAdminAction(activity, viewModel, origin, "拒绝申请") {
                                viewModel.decide(origin, target.deviceId, "reject", null)
                            }
                        },
                        onBlock = { target ->
                            gatedAdminAction(activity, viewModel, origin, "拉黑设备") {
                                viewModel.decide(origin, target.deviceId, "block", null)
                            }
                        },
                    )

                    tabKey == "已授权" -> GrantsTab(
                        data = data,
                        now = viewModel.calibratedNow(origin),
                        onRenew = { renewTarget = it },
                        onRevoke = { revokeTarget = it },
                        onPolicy = {
                            ensurePolicyTemplatesLoaded()
                            grantPolicyTarget = it
                        },
                        onEditRemark = { grantRemarkTarget = it },
                        onDeleteRevoked = { grantDeleteTarget = it },
                    )

                    tabKey == "权限模板" -> {
                        val policyState by viewModel.policyState.collectAsStateWithLifecycle()
                        PolicyTab(
                            origin = origin,
                            viewModel = viewModel,
                            state = policyState[origin],
                            onCreate = {
                                policyEditing = null
                                policyEditorOpen = true
                            },
                            onEdit = {
                                policyEditing = it
                                policyEditorOpen = true
                            },
                            onDelete = { policyDeleteTarget = it },
                        )
                    }

                    tabKey == "在线会话" -> {
                        val sessionState by viewModel.sessionState.collectAsStateWithLifecycle()
                        SessionsTab(
                            origin = origin,
                            viewModel = viewModel,
                            state = sessionState[origin],
                            now = viewModel.calibratedNow(origin),
                            onRevokeSession = { revokeSessionTarget = it },
                            onRevokeActor = { revokeActorTarget = it },
                        )
                    }

                    else -> AuditTab(origin = origin, viewModel = viewModel, activity = activity)
                }
            }

            TextButton(
                onClick = { confirmPurge = true },
                enabled = !purging,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 2.dp),
            ) {
                Text(
                    text = if (purging) "删除中…" else "删除站点",
                    color = colors.danger,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }

    pendingPolicyTarget?.let { target ->
        val policyState by viewModel.policyState.collectAsStateWithLifecycle()
        PolicyPickDialog(
            title = "批准并选择权限模板",
            templates = policyState[origin]?.items ?: emptyList(),
            onPick = { picked ->
                pendingPolicyTarget = null
                pendingPolicyId = picked
                // Always send policy_id explicitly, including null ("v1 compat").
                pendingPolicyProvided = true
                approveTarget = target
            },
            onDismiss = { pendingPolicyTarget = null },
        )
    }

    approveTarget?.let { target ->
        DurationPickerDialog(
            title = "选择有效期",
            onDismiss = { approveTarget = null },
            onSelect = { _, durationMs ->
                approveTarget = null
                gatedAdminAction(activity, viewModel, origin, "批准申请") {
                    viewModel.decide(origin, target.deviceId, "approve", durationMs, pendingPolicyId, pendingPolicyProvided)
                }
            },
        )
    }

    if (policyEditorOpen) {
        PolicyEditorDialog(
            origin = origin,
            viewModel = viewModel,
            activity = activity,
            template = policyEditing,
            onDismiss = { policyEditorOpen = false },
        )
    }

    policyDeleteTarget?.let { policy ->
        AlertDialog(
            onDismissRequest = { policyDeleteTarget = null },
            title = { DialogTitle("删除权限模板") },
            text = {
                DialogBodyText(
                    if (policy.activeGrants > 0) {
                        "该模板正被 ${policy.activeGrants} 个有效授权引用，需先切换或吊销后才能删除。"
                    } else {
                        "将删除模板「${policy.name}」（${policy.policyId}）。"
                    },
                )
            },
            confirmButton = {
                if (policy.activeGrants > 0) {
                    DialogSecondaryButton(text = "知道了", onClick = { policyDeleteTarget = null })
                } else {
                    DialogDangerButton(
                        text = "确认删除",
                        onClick = {
                            policyDeleteTarget = null
                            gatedAdminAction(activity, viewModel, origin, "删除权限模板") {
                                viewModel.deletePolicy(origin, policy.policyId)
                            }
                        },
                    )
                }
            },
            dismissButton = {
                if (policy.activeGrants == 0) {
                    DialogSecondaryButton(text = "取消", onClick = { policyDeleteTarget = null })
                }
            },
        )
    }

    grantPolicyTarget?.let { grant ->
        val policyState by viewModel.policyState.collectAsStateWithLifecycle()
        PolicyPickDialog(
            title = "切换权限模板",
            templates = policyState[origin]?.items ?: emptyList(),
            onPick = { picked ->
                grantPolicyTarget = null
                gatedAdminAction(activity, viewModel, origin, "切换权限模板") {
                    viewModel.setGrantPolicy(origin, grant.deviceId, picked)
                }
            },
            onDismiss = { grantPolicyTarget = null },
        )
    }

    revokeSessionTarget?.let { session ->
        AlertDialog(
            onDismissRequest = { revokeSessionTarget = null },
            title = { DialogTitle("下线此设备") },
            text = { DialogBodyText("立即吊销该浏览器会话（${session.uaHint.ifBlank { "未知设备" }}），下一次请求将要求重新扫码。") },
            confirmButton = {
                DialogDangerButton(
                    text = "确认下线",
                    onClick = {
                        revokeSessionTarget = null
                        gatedAdminAction(activity, viewModel, origin, "下线该会话") {
                            viewModel.revokeSession(origin, session)
                        }
                    },
                )
            },
            dismissButton = { DialogSecondaryButton(text = "取消", onClick = { revokeSessionTarget = null }) },
        )
    }

    revokeActorTarget?.let { actor ->
        AlertDialog(
            onDismissRequest = { revokeActorTarget = null },
            title = { DialogTitle("下线该成员全部会话") },
            text = { DialogBodyText("将立即吊销 ${actor.take(18)}… 的所有在线浏览器会话。") },
            confirmButton = {
                DialogDangerButton(
                    text = "全部下线",
                    onClick = {
                        revokeActorTarget = null
                        gatedAdminAction(activity, viewModel, origin, "下线该成员全部会话") {
                            viewModel.revokeActorSessions(origin, actor)
                        }
                    },
                )
            },
            dismissButton = { DialogSecondaryButton(text = "取消", onClick = { revokeActorTarget = null }) },
        )
    }

    renewTarget?.let { grant ->
        DurationPickerDialog(
            title = "选择新的有效期",
            onDismiss = { renewTarget = null },
            onSelect = { _, durationMs ->
                renewTarget = null
                gatedAdminAction(activity, viewModel, origin, "续期授权") {
                    viewModel.renew(origin, grant.deviceId, durationMs)
                }
            },
        )
    }

    revokeTarget?.let { grant ->
        AlertDialog(
            onDismissRequest = { revokeTarget = null },
            title = { DialogTitle("吊销设备") },
            text = {
                DialogBodyText("立即吊销 ${grant.fingerprint} 的授权并踢出其浏览器会话。")
            },
            confirmButton = {
                DialogDangerButton(
                    text = "确认吊销",
                    onClick = {
                        revokeTarget = null
                        gatedAdminAction(activity, viewModel, origin, "吊销授权") {
                            viewModel.revoke(origin, grant.deviceId)
                        }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { revokeTarget = null })
            },
        )
    }

    grantRemarkTarget?.let { grant ->
        var remarkText by remember(grant.deviceId) { mutableStateOf(grant.remark) }
        val tooLong = remarkText.length > 100
        val hasControl = remarkText.any { it.isISOControl() }
        val invalid = tooLong || hasControl
        AlertDialog(
            onDismissRequest = { grantRemarkTarget = null },
            title = { DialogTitle("修改成员备注") },
            text = {
                Column(Modifier.fillMaxWidth()) {
                    DialogHintText("短指纹 ${grant.fingerprint} · 仅管理员可见，留空保存即清空备注。")
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = remarkText,
                        onValueChange = { remarkText = it.take(120) },
                        label = { Text("备注") },
                        placeholder = { Text("例如：张三的办公手机") },
                        singleLine = true,
                        isError = invalid,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    DialogHintText(
                        text = if (invalid) {
                            "不能包含控制字符，且最长 100 个字符（当前 ${remarkText.length}）。"
                        } else {
                            "${remarkText.length}/100"
                        },
                        color = if (invalid) colors.danger else null,
                    )
                }
            },
            confirmButton = {
                DialogPrimaryButton(
                    text = "保存",
                    onClick = {
                        val target = grant.deviceId
                        val text = remarkText
                        grantRemarkTarget = null
                        gatedAdminAction(activity, viewModel, origin, "修改成员备注") {
                            viewModel.setGrantRemark(origin, target, text)
                        }
                    },
                    enabled = !invalid,
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { grantRemarkTarget = null })
            },
        )
    }

    grantDeleteTarget?.let { grant ->
        AlertDialog(
            onDismissRequest = { grantDeleteTarget = null },
            title = { DialogTitle("删除授权记录") },
            text = {
                DialogBodyText(
                    "将永久删除已吊销成员「${grant.remark.ifBlank { grant.fingerprint }}」的授权记录（短指纹 ${grant.fingerprint}）。\n\n此操作不可恢复；该成员之后仍可重新扫码申请。",
                )
            },
            confirmButton = {
                DialogDangerButton(
                    text = "删除记录",
                    onClick = {
                        val target = grant.deviceId
                        grantDeleteTarget = null
                        gatedAdminAction(activity, viewModel, origin, "删除授权记录") {
                            viewModel.deleteRevokedGrant(origin, target)
                        }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { grantDeleteTarget = null })
            },
        )
    }

    if (renameOpen) {
        var nameText by remember { mutableStateOf(siteName) }
        AlertDialog(
            onDismissRequest = { renameOpen = false },
            title = { DialogTitle("重命名站点") },
            text = {
                Column {
                    DialogHintText(origin)
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = nameText,
                        onValueChange = { nameText = filterSiteNameInput(it) },
                        label = { Text("站点名称") },
                        placeholder = { Text("留空恢复默认") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                DialogPrimaryButton(
                    text = "保存",
                    onClick = {
                        renameOpen = false
                        viewModel.renameSite(origin, nameText)
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { renameOpen = false })
            },
        )
    }

    if (confirmPurge) {
        AlertDialog(
            onDismissRequest = { confirmPurge = false },
            title = { DialogTitle("删除站点") },
            text = {
                DialogBodyText(
                    "${siteName}\n${origin}\n\n将立即撤销所有已批准用户权限；重新添加需重新配置 Cloudflare 的 SCANLATCH_ADMIN_KEYS 和 SCANLATCH_SESSION_SECRET。",
                )
            },
            confirmButton = {
                DialogDangerButton(
                    text = "删除",
                    onClick = {
                        confirmPurge = false
                        if (viewModel.isHardwareBiometricBound(origin)) {
                            runPurge()
                        } else {
                            withBiometric(activity, "删除站点", biometricSubtitle("删除站点", siteName), viewModel) {
                                runPurge()
                            }
                        }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { confirmPurge = false })
            },
        )
    }

    unreachableReason?.let { reason ->
        AlertDialog(
            onDismissRequest = { unreachableReason = null },
            title = { DialogTitle("无法在站点侧撤销") },
            text = {
                Column {
                    DialogBodyText("站点未能确认删除，是否仅删除本机记录？")
                    Spacer(Modifier.height(8.dp))
                    DialogHintText("（$reason）\n远端未能同步撤销：站点侧的授权与会话仍然有效，仅删除本机记录不会撤销它们。")
                }
            },
            confirmButton = {
                DialogDangerButton(
                    text = "仅删除本机记录",
                    onClick = {
                        unreachableReason = null
                        // Local-only fallback: always require an explicit system
                        // identity check (the key is not used on this path).
                        withBiometric(
                            activity,
                            "仅删除本机记录",
                            biometricSubtitle("仅删除本机记录", siteName),
                            viewModel,
                        ) {
                            viewModel.deleteLocalSiteOnly(origin)
                            onBack()
                        }
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { unreachableReason = null })
            },
        )
    }
}

/**
 * Every write action is gated by a BiometricPrompt. Legacy hardware-auth keys
 * (setUserAuthenticationRequired(true)) are additionally unlocked by
 * BiometricPrompt.CryptoObject inside the signature call.
 */
internal fun gatedAdminAction(
    activity: FragmentActivity,
    viewModel: MainViewModel,
    origin: String,
    title: String,
    onConfirmed: () -> Unit,
) {
    if (viewModel.isHardwareBiometricBound(origin)) {
        onConfirmed()
        return
    }
    withBiometric(activity, title, biometricSubtitle(title, viewModel.siteNameOf(origin)), viewModel, onConfirmed)
}

internal fun withBiometric(
    activity: FragmentActivity,
    title: String,
    subtitle: String,
    viewModel: MainViewModel,
    onConfirmed: () -> Unit,
) {
    if (!BiometricGate.isAvailable(activity)) {
        viewModel.setNotice("本机未设置锁屏或生物识别，无法执行此操作")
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
        EmptyTab("暂无待审批申请")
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
                    PolicyChip(item.policyId)
                    Spacer(Modifier.height(3.dp))
                    Text(
                        text = "IP ${item.clientIp.ifBlank { "—" }} · ${item.deviceId.take(10)}…",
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
    onPolicy: (GrantInfo) -> Unit = {},
    onEditRemark: (GrantInfo) -> Unit = {},
    onDeleteRevoked: (GrantInfo) -> Unit = {},
) {
    val colors = LocalScanLatchColors.current
    if (data.grants.isEmpty()) {
        EmptyTab("暂无已授权成员")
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
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = grant.remark.ifBlank { "（无备注）" },
                                    style = MaterialTheme.typography.titleMedium,
                                    color = colors.textPrimary,
                                    modifier = Modifier.weight(1f),
                                )
                                Spacer(Modifier.width(4.dp))
                                // Explicit edit affordance right next to the remark text.
                                IconButton(
                                    onClick = { onEditRemark(grant) },
                                    modifier = Modifier.size(32.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Outlined.Edit,
                                        contentDescription = "修改成员备注",
                                        tint = colors.accent,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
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
                            PolicyChip(grant.policyId)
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
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = { onPolicy(grant) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(40.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) { Text("切换权限模板") }
                    }
                    if (grant.status == "revoked") {
                        Spacer(Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = { onDeleteRevoked(grant) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(42.dp),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.5f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger),
                        ) { Text("删除记录", fontWeight = FontWeight.SemiBold) }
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

private val AUDIT_FILTERS: List<Pair<String, String>> = listOf(
    "all" to "全部",
    "login" to "登录",
    "access" to "申请与审批",
    "admin" to "管理操作",
    "security" to "异常拦截",
)

@Composable
private fun AuditRow(event: AuditEvent, onClick: () -> Unit) {
    val colors = LocalScanLatchColors.current
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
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

@Composable
private fun AuditTab(origin: String, viewModel: MainViewModel, activity: FragmentActivity) {
    val colors = LocalScanLatchColors.current
    val state by viewModel.auditState.collectAsStateWithLifecycle()
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()
    var deleteTarget by remember { mutableStateOf<AuditEvent?>(null) }
    var clearDialogOpen by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }

    // First page whenever the tab appears or the filter changes.
    LaunchedEffect(origin, state.category) { viewModel.loadAudit(origin) }

    // Invisible infinite scroll: within 5 items of the end with hasMore -> next page.
    val nearEnd by remember {
        derivedStateOf {
            val info = listState.layoutInfo
            val total = info.totalItemsCount
            if (total == 0) {
                false
            } else {
                val lastVisible = info.visibleItemsInfo.lastOrNull()?.index ?: -1
                lastVisible >= total - 5
            }
        }
    }
    LaunchedEffect(nearEnd, state.hasMore, state.loading, state.loadingMore) {
        if (nearEnd && state.hasMore && !state.loading && !state.loadingMore) {
            viewModel.loadMoreAudit(origin)
        }
    }

    fun runDelete(ids: List<Long>? = null, clearAll: Boolean = false, category: String? = null) {
        if (deleting) return
        deleting = true
        scope.launch {
            when (val result = viewModel.deleteAudit(origin, ids, clearAll, category)) {
                is AuditDeleteResult.Done -> {
                    deleting = false
                    viewModel.setNotice(if (result.deleted > 0) "已删除 ${result.deleted} 条日志" else "没有可删除的日志")
                    viewModel.loadAudit(origin)
                }
                is AuditDeleteResult.Failed -> {
                    deleting = false
                    viewModel.setNotice(result.message)
                }
            }
        }
    }

    fun confirmDelete(title: String, ids: List<Long>? = null, clearAll: Boolean = false, category: String? = null) {
        if (viewModel.isHardwareBiometricBound(origin)) {
            // Legacy auth-bound key: BiometricPrompt.CryptoObject unlocks it while signing.
            runDelete(ids, clearAll, category)
        } else {
            withBiometric(activity, title, biometricSubtitle(title, viewModel.siteNameOf(origin)), viewModel) {
                runDelete(ids, clearAll, category)
            }
        }
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AUDIT_FILTERS.forEach { (key, label) ->
                val selected = state.category == key
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(if (selected) colors.accent else colors.secondarySurface)
                        .border(1.dp, if (selected) colors.accent else colors.border, RoundedCornerShape(50))
                        .clickable(enabled = !deleting) {
                            if (state.category == key) viewModel.loadAudit(origin)
                            else viewModel.setAuditCategory(origin, key)
                        }
                        .padding(horizontal = 14.dp, vertical = 7.dp),
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (selected) colors.onAccent else colors.textSecondary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "共 ${state.items.size} 条",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.weight(1f))
            TextButton(onClick = { clearDialogOpen = true }, enabled = !deleting) {
                Text("清理日志", color = colors.danger, fontWeight = FontWeight.SemiBold)
            }
        }
        if (state.error != null) {
            Text(
                text = state.error ?: "",
                style = MaterialTheme.typography.bodySmall,
                color = colors.danger,
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
            )
        }
        when {
            state.loading && state.items.isEmpty() -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = colors.accent)
            }

            state.items.isEmpty() -> EmptyTab("暂无审计事件")

            else -> LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 20.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(state.items, key = { it.id }) { event ->
                    AuditRow(event = event, onClick = { deleteTarget = event })
                }
                if (state.loadingMore) {
                    item {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            CircularProgressIndicator(
                                color = colors.accent,
                                modifier = Modifier.size(22.dp),
                                strokeWidth = 2.dp,
                            )
                        }
                    }
                }
            }
        }
    }

    deleteTarget?.let { event ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            title = { DialogTitle("删除日志") },
            text = { DialogBodyText("${auditLabel(event.eventType)} · ${formatDateTime(event.createdAt)}") },
            confirmButton = {
                DialogDangerButton(
                    text = "删除",
                    onClick = {
                        deleteTarget = null
                        confirmDelete("删除审计日志", ids = listOf(event.id))
                    },
                )
            },
            dismissButton = { DialogSecondaryButton(text = "取消", onClick = { deleteTarget = null }) },
        )
    }

    if (clearDialogOpen) {
        val filterLabel = AUDIT_FILTERS.firstOrNull { it.first == state.category }?.second ?: "全部"
        AlertDialog(
            onDismissRequest = { clearDialogOpen = false },
            title = { DialogTitle("清理日志") },
            text = {
                Column {
                    DialogBodyText(
                        if (state.category == "all") {
                            "将清空本站点全部审计日志，不可恢复。"
                        } else {
                            "清理「$filterLabel」筛选下的日志，或清空全部日志。"
                        },
                    )
                    if (state.category != "all") {
                        Spacer(Modifier.height(12.dp))
                        OutlinedButton(
                            onClick = {
                                clearDialogOpen = false
                                confirmDelete("清理审计日志", category = state.category)
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.55f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger),
                        ) { Text("仅清理「$filterLabel」", fontWeight = FontWeight.SemiBold) }
                    }
                }
            },
            confirmButton = {
                DialogDangerButton(
                    text = "清空全部",
                    onClick = {
                        clearDialogOpen = false
                        confirmDelete("清理审计日志", clearAll = true)
                    },
                )
            },
            dismissButton = {
                DialogSecondaryButton(text = "取消", onClick = { clearDialogOpen = false })
            },
        )
    }
}

@Composable
private fun EmptyTab(title: String) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(30.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
    }
}

@Composable
private fun DurationPickerDialog(
    title: String,
    onDismiss: () -> Unit,
    onSelect: (label: String, durationMs: Long?) -> Unit,
) {
    val choices: List<Triple<String, String, Long?>> = listOf(
        Triple("1 小时", "到期后需要重新申请或续期", 60L * 60L * 1000L),
        Triple("24 小时", "到期后需要重新申请或续期", 24L * 60L * 60L * 1000L),
        Triple("7 天", "到期后需要重新申请或续期", 7L * 24L * 60L * 60L * 1000L),
        Triple("30 天", "到期后需要重新申请或续期", 30L * 24L * 60L * 60L * 1000L),
        Triple("永久", "不会自动过期，可随时手动吊销", null),
    )
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { DialogTitle(title) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                choices.forEach { (label, hint, duration) ->
                    DialogChoiceCard(
                        title = label,
                        subtitle = hint,
                        accentTitle = duration != null,
                        onClick = { onSelect(label, duration) },
                    )
                }
            }
        },
        confirmButton = {
            DialogSecondaryButton(text = "取消", onClick = onDismiss)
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
    "policy_upserted" -> "保存模板"
    "policy_deleted" -> "删除模板"
    "site_purged" -> "删除站点"
    "member_left" -> "成员主动退出"
    "member_apply_withdrawn" -> "成员撤回申请"
    "grant_remark_updated" -> "修改成员备注"
    "grant_deleted" -> "删除授权记录"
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

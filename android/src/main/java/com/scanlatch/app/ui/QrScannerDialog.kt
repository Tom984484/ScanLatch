package com.scanlatch.app.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.AspectRatioStrategy
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * In-app scanner: CameraX preview + ZXing decoder. Opens no external Activity
 * and does not depend on Google Play Services.
 */
@Composable
fun QrScannerDialog(
    title: String,
    onDecoded: (String) -> Unit,
    onCancel: () -> Unit,
    onUnavailable: (String) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val accent = MaterialTheme.colorScheme.primary
    val onAccent = MaterialTheme.colorScheme.onPrimary
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }
    val analysisExecutor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember {
        PreviewView(context).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }
    val delivered = remember { AtomicBoolean(false) }
    val reportedUnavailable = remember { AtomicBoolean(false) }
    val currentOnDecoded = rememberUpdatedState(onDecoded)
    val currentOnUnavailable = rememberUpdatedState(onUnavailable)

    var hasPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var permissionDenied by remember { mutableStateOf(false) }
    // The in-flight camera-permission dialog; null when none is pending.
    var permissionHandle by remember { mutableStateOf<ActiveSystemPrompt.Handle?>(null) }
    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        // The permission dialog pauses the activity; it is no longer in flight.
        permissionHandle?.release()
        permissionHandle = null
        hasPermission = granted
        permissionDenied = !granted
    }

    fun requestCameraPermission() {
        // Re-entrancy guard: one permission dialog at a time.
        if (permissionHandle != null) return
        // A system dialog is about to cover the activity (fires ON_STOP): count it
        // so the app lock does not trigger and re-prompt when the dialog closes.
        val handle = ActiveSystemPrompt.acquire()
        permissionHandle = handle
        try {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        } catch (_: Exception) {
            handle.release()
            permissionHandle = null
        }
    }

    LaunchedEffect(Unit) {
        if (!hasPermission) requestCameraPermission()
    }

    DisposableEffect(Unit) {
        onDispose {
            // Dialog leaves composition with a permission request still in flight.
            permissionHandle?.release()
            permissionHandle = null
            analysisExecutor.shutdown()
        }
    }

    DisposableEffect(hasPermission, lifecycleOwner) {
        if (!hasPermission) {
            onDispose { }
        } else {
            val active = AtomicBoolean(true)
            val future = ProcessCameraProvider.getInstance(context)
            val listener = Runnable {
                if (!active.get()) return@Runnable
                try {
                    val provider = future.get()
                    val selector = when {
                        provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA) ->
                            CameraSelector.DEFAULT_BACK_CAMERA
                        provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA) ->
                            CameraSelector.DEFAULT_FRONT_CAMERA
                        else -> null
                    }
                    if (selector == null) {
                        if (reportedUnavailable.compareAndSet(false, true)) {
                            currentOnUnavailable.value("扫码组件不可用：未检测到可用摄像头")
                        }
                        return@Runnable
                    }
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }
                    val resolutionSelector = ResolutionSelector.Builder()
                        .setAspectRatioStrategy(AspectRatioStrategy.RATIO_16_9_FALLBACK_AUTO_STRATEGY)
                        .setResolutionStrategy(
                            ResolutionStrategy(
                                Size(1280, 720),
                                ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER,
                            ),
                        )
                        .build()
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .setResolutionSelector(resolutionSelector)
                        .build()
                    analysis.setAnalyzer(
                        analysisExecutor,
                        QrCodeAnalyzer { raw ->
                            if (delivered.compareAndSet(false, true)) {
                                mainExecutor.execute { currentOnDecoded.value(raw) }
                            }
                        },
                    )
                    provider.unbindAll()
                    provider.bindToLifecycle(lifecycleOwner, selector, preview, analysis)
                } catch (e: Exception) {
                    if (active.get() && reportedUnavailable.compareAndSet(false, true)) {
                        mainExecutor.execute {
                            currentOnUnavailable.value(
                                "扫码组件不可用：${e.message?.take(80) ?: "无法启动相机"}",
                            )
                        }
                    }
                }
            }
            future.addListener(listener, mainExecutor)
            onDispose {
                active.set(false)
                runCatching { if (future.isDone) future.get().unbindAll() }
            }
        }
    }

    Dialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black),
        ) {
            if (hasPermission) {
                AndroidView(
                    factory = { previewView },
                    modifier = Modifier.fillMaxSize(),
                )
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color.Black.copy(alpha = 0.28f)),
                )
                Column(
                    modifier = Modifier.align(Alignment.Center),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(258.dp)
                            .border(2.dp, accent, RoundedCornerShape(24.dp)),
                    )
                    Spacer(Modifier.height(18.dp))
                    Text(
                        text = "将扫闩二维码放入框内，自动识别",
                        style = MaterialTheme.typography.bodyMedium,
                        color = Color.White,
                        textAlign = TextAlign.Center,
                    )
                }
            } else {
                Column(
                    modifier = Modifier
                        .align(Alignment.Center)
                        .padding(horizontal = 30.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.QrCodeScanner,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(56.dp),
                    )
                    Text(
                        text = "需要相机权限",
                        style = MaterialTheme.typography.titleLarge,
                        color = Color.White,
                    )
                    Text(
                        text = if (permissionDenied) {
                            "未获得相机权限。扫码只在当前 App 内使用相机预览，不会上传或跳转外部应用。"
                        } else {
                            "扫码只在当前 App 内使用相机预览；授权后即可继续。"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = Color.White.copy(alpha = 0.82f),
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(4.dp))
                    Button(
                        onClick = { requestCameraPermission() },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = accent,
                            contentColor = onAccent,
                        ),
                    ) {
                        Text(if (permissionDenied) "重新授权相机" else "允许使用相机")
                    }
                    if (permissionDenied) {
                        TextButton(onClick = { openAppSettings(context) }) {
                            Text("去系统设置授权", color = accent)
                        }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 6.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onCancel) {
                    Icon(
                        imageVector = Icons.Outlined.Close,
                        contentDescription = "取消扫码",
                        tint = Color.White,
                    )
                }
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    color = Color.White,
                )
            }
        }
    }
}

private fun openAppSettings(context: Context) {
    runCatching {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    }
}

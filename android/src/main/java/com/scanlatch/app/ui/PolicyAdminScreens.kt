package com.scanlatch.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.scanlatch.app.data.OnlineSession
import com.scanlatch.app.data.PolicyPathRules
import com.scanlatch.app.data.PolicyTemplate
import com.scanlatch.app.ui.theme.LocalScanLatchColors
import com.scanlatch.app.ui.theme.MonoNumeric
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.launch

private val POLICY_ID_RE = Regex("^[a-z0-9_-]{1,48}$")
private val RESERVED_POLICY_IDS = setOf("admin", "default")

/** Compact template label used in pending / grant / session lists. */
@Composable
fun PolicyChip(policyId: String?, policyName: String? = null) {
    val colors = LocalScanLatchColors.current
    val label = when {
        policyId.isNullOrBlank() -> "默认（v1）"
        !policyName.isNullOrBlank() -> policyName
        else -> policyId
    }
    Text(
        text = "模板 · $label",
        style = MaterialTheme.typography.labelSmall,
        color = colors.accent,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier
            .padding(top = 4.dp),
    )
}

/** 3 quick presets that cover the common cases. */
data class PolicyPreset(
    val label: String,
    val policyId: String,
    val name: String,
    val description: String,
    val allowPaths: String,
    val denyPaths: String,
    val methods: String,
)

val POLICY_PRESETS: List<PolicyPreset> = listOf(
    PolicyPreset(
        label = "只读全站",
        policyId = "readonly",
        name = "只读全站",
        description = "仅允许 GET/HEAD",
        allowPaths = "/",
        denyPaths = "",
        methods = "GET,HEAD",
    ),
    PolicyPreset(
        label = "后台管理",
        policyId = "admin-panel",
        name = "后台管理",
        description = "仅 /admin 前缀，读写均可；/admin/secret 除外",
        allowPaths = "/admin",
        denyPaths = "/admin/secret",
        methods = "GET,POST,PUT,PATCH,DELETE",
    ),
    PolicyPreset(
        label = "前台只读",
        policyId = "frontend",
        name = "前台只读",
        description = "仅 /app 与 /api/public 的 GET",
        allowPaths = "/app\n/api/public",
        denyPaths = "/app/secret",
        methods = "GET",
    ),
)

internal fun splitPathInput(text: String): List<String> =
    text.split('\n', ',', '，').map { it.trim() }.filter { it.isNotEmpty() }

internal fun splitMethodInput(text: String): List<String> {
    val raw = text.trim()
    if (raw.isEmpty() || raw == "*") return listOf("*")
    return raw.split(',', '，', ' ').map { it.trim().uppercase(Locale.ROOT) }.filter { it.isNotEmpty() }.distinct()
}

private fun nowText(ts: Long): String =
    SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()).format(Date(ts))

@Composable
private fun PolicyEmpty(title: String, hint: String) {
    val colors = LocalScanLatchColors.current
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(title, style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
        Spacer(Modifier.height(6.dp))
        Text(hint, style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
    }
}

/* ------------------------------ policy list ------------------------------ */

@Composable
fun PolicyTab(
    origin: String,
    viewModel: MainViewModel,
    state: PolicyUiState?,
    onCreate: () -> Unit,
    onEdit: (PolicyTemplate) -> Unit,
    onDelete: (PolicyTemplate) -> Unit,
) {
    val colors = LocalScanLatchColors.current
    val items = state?.items ?: emptyList()
    Column(Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "权限模板（${items.size}）",
                style = MaterialTheme.typography.titleSmall,
                color = colors.textPrimary,
                modifier = Modifier.weight(1f),
            )
            Button(
                onClick = onCreate,
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                colors = ButtonDefaults.buttonColors(containerColor = colors.accent, contentColor = colors.onAccent),
            ) { Text("新建") }
        }
        if (state?.error != null) {
            Text(
                text = state.error,
                color = colors.danger,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp),
            )
        }
        if (items.isEmpty()) {
            PolicyEmpty("暂无权限模板", "未绑定模板的成员按 v1 兼容规则放行（仍受管理员专属路径约束）")
            return
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 20.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            items(items, key = { it.policyId }) { policy ->
                Card(
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(containerColor = colors.card),
                    border = BorderStroke(1.dp, colors.border),
                ) {
                    Column(Modifier.padding(16.dp)) {
                        Row(verticalAlignment = Alignment.Top) {
                            Column(Modifier.weight(1f)) {
                                Text(policy.name, style = MaterialTheme.typography.titleMedium, color = colors.textPrimary)
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = policy.policyId,
                                    style = MonoNumeric.copy(fontSize = 12.sp),
                                    color = colors.accent,
                                )
                            }
                            Text(
                                text = "引用 ${policy.activeGrants}",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (policy.activeGrants > 0) colors.accent else colors.textSecondary,
                            )
                        }
                        if (policy.description.isNotBlank()) {
                            Spacer(Modifier.height(6.dp))
                            Text(policy.description, style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "允许：${policy.allowPaths.joinToString(" , ").ifBlank { "（空 = 全部拒绝）" }}",
                            style = MonoNumeric.copy(fontSize = 11.sp),
                            color = colors.textSecondary,
                        )
                        Text(
                            text = "拒绝：${policy.denyPaths.joinToString(" , ").ifBlank { "—" }}",
                            style = MonoNumeric.copy(fontSize = 11.sp),
                            color = colors.textSecondary,
                        )
                        Text(
                            text = "方法：${policy.methods.joinToString(" , ")}",
                            style = MonoNumeric.copy(fontSize = 11.sp),
                            color = colors.textSecondary,
                        )
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { onEdit(policy) },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(40.dp),
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, colors.border),
                                contentPadding = PaddingValues(horizontal = 4.dp),
                            ) { Text("编辑") }
                            OutlinedButton(
                                onClick = { onDelete(policy) },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(40.dp),
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, colors.danger.copy(alpha = 0.45f)),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger),
                                contentPadding = PaddingValues(horizontal = 4.dp),
                            ) { Text("删除") }
                        }
                    }
                }
            }
        }
    }
}

/* ---------------------------- create / edit ------------------------------ */

@Composable
fun PolicyEditorDialog(
    origin: String,
    viewModel: MainViewModel,
    activity: FragmentActivity,
    template: PolicyTemplate?,
    onDismiss: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    var policyId by remember { mutableStateOf(template?.policyId ?: "") }
    var name by remember { mutableStateOf(template?.name ?: "") }
    var description by remember { mutableStateOf(template?.description ?: "") }
    var allowText by remember { mutableStateOf(template?.allowPaths?.joinToString("\n") ?: "") }
    var denyText by remember { mutableStateOf(template?.denyPaths?.joinToString("\n") ?: "") }
    var methodsText by remember { mutableStateOf(template?.methods?.joinToString(",") ?: "*") }
    var error by remember { mutableStateOf<String?>(null) }
    var saving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val editing = template != null

    fun applyPreset(preset: PolicyPreset) {
        if (!editing) policyId = preset.policyId
        name = preset.name
        description = preset.description
        allowText = preset.allowPaths
        denyText = preset.denyPaths
        methodsText = preset.methods
        error = null
    }

    fun validateAndSave() {
        if (saving) return
        val id = policyId.trim()
        if (!POLICY_ID_RE.matches(id) || id in RESERVED_POLICY_IDS) {
            error = "模板 ID 仅允许 1-48 位小写字母、数字、_、-，且不能使用 admin/default"
            return
        }
        if (name.isBlank()) {
            error = "请填写模板名称"
            return
        }
        val allow = PolicyPathRules.normalizePaths(splitPathInput(allowText))
        if (allow == null) {
            error = "路径非法：需以 / 开头，且不能包含 ?、#、..、//、\\、: 或编码陷阱"
            return
        }
        val deny = PolicyPathRules.normalizePaths(splitPathInput(denyText))
        if (deny == null) {
            error = "路径非法：需以 / 开头，且不能包含 ?、#、..、//、\\、: 或编码陷阱"
            return
        }
        val methods = PolicyPathRules.normalizeMethods(splitMethodInput(methodsText))
        if (methods == null) {
            error = "方法仅允许大写 GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS 或 *"
            return
        }
        error = null
        gatedAdminAction(activity, viewModel, origin, "保存权限模板") {
            if (!saving) {
                saving = true
                scope.launch {
                    val failure = viewModel.upsertPolicy(
                        origin,
                        id,
                        name.trim(),
                        description.trim(),
                        allow,
                        deny,
                        methods,
                    )
                    saving = false
                    if (failure == null) onDismiss() else error = failure
                }
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!saving) onDismiss() },
        title = { DialogTitle(if (editing) "编辑权限模板" else "新建权限模板") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                DialogHintText("从预设快速填充，或逐项填写。")
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    POLICY_PRESETS.forEach { preset ->
                        OutlinedButton(
                            onClick = { applyPreset(preset) },
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) { Text(preset.label, fontSize = 11.sp) }
                    }
                }
                Spacer(Modifier.height(14.dp))
                OutlinedTextField(
                    value = policyId,
                    onValueChange = { if (!editing) policyId = it.filter { c -> c.isLetterOrDigit() || c == '_' || c == '-' }.lowercase(Locale.ROOT) },
                    enabled = !editing,
                    label = { Text("模板 ID") },
                    placeholder = { Text("例如 team-readonly") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(60) },
                    label = { Text("名称") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = description,
                    onValueChange = { description = it.take(200) },
                    label = { Text("说明（可选）") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = allowText,
                    onValueChange = { allowText = it },
                    label = { Text("允许路径（每行一个前缀）") },
                    placeholder = { Text("/admin\n/api") },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = denyText,
                    onValueChange = { denyText = it },
                    label = { Text("拒绝路径（优先于允许）") },
                    placeholder = { Text("/admin/secret") },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = methodsText,
                    onValueChange = { methodsText = it },
                    label = { Text("方法（逗号分隔，或 *）") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!editing && allowText.isBlank()) {
                    Spacer(Modifier.height(8.dp))
                    DialogHintText("允许路径为空时该模板默认全部拒绝", color = colors.warning)
                }
                if (error != null) {
                    Spacer(Modifier.height(8.dp))
                    DialogHintText(error ?: "", color = colors.danger)
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                text = if (saving) "保存中…" else "保存",
                onClick = { validateAndSave() },
                enabled = !saving,
            )
        },
        dismissButton = {
            DialogSecondaryButton(text = "取消", onClick = onDismiss, enabled = !saving)
        },
    )
}

/* ----------------------------- online sessions --------------------------- */

@Composable
fun SessionsTab(
    origin: String,
    viewModel: MainViewModel,
    state: SessionUiState?,
    now: Long,
    onRevokeSession: (OnlineSession) -> Unit,
    onRevokeActor: (String) -> Unit,
) {
    val colors = LocalScanLatchColors.current
    val items = state?.items ?: emptyList()
    if (state?.error != null) {
        Text(
            text = state.error,
            color = colors.danger,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(20.dp),
        )
    }
    if (items.isEmpty()) {
        PolicyEmpty("暂无在线会话", "已登录的浏览器会出现在这里；只显示不可逆句柄，不显示会话凭据")
        return
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(items, key = { it.sessionHandle }) { session ->
            val expired = session.expiresAt <= now
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = colors.card),
                border = BorderStroke(1.dp, colors.border),
            ) {
                Column(Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.Top) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = if (session.role == "admin") "管理员 · ${session.actorId}" else "成员 · ${session.actorId.take(14)}…",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.textPrimary,
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = "句柄 ${session.sessionHandle}",
                                style = MonoNumeric.copy(fontSize = 11.sp),
                                color = colors.accent,
                            )
                        }
                        Text(
                            text = if (expired) "已过期" else "在线",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (expired) colors.textSecondary else colors.accent,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "${session.uaHint.ifBlank { "未知设备" }} · 最近活跃 ${nowText(session.lastSeenAt ?: session.createdAt)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                    Text(
                        text = "登录 ${nowText(session.createdAt)} · 到期 ${nowText(session.expiresAt)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                    if (session.role == "member") {
                        PolicyChip(session.policyId)
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onRevokeSession(session) },
                            modifier = Modifier
                                .weight(1f)
                                .height(40.dp),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 4.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = colors.danger, contentColor = Color.White),
                        ) { Text("下线此设备", fontSize = 12.sp) }
                        OutlinedButton(
                            onClick = { onRevokeActor(session.actorId) },
                            modifier = Modifier
                                .weight(1f)
                                .height(40.dp),
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 4.dp),
                            border = BorderStroke(1.dp, colors.border),
                        ) {
                            Text(
                                text = if (session.role == "admin") "下线该账号全部" else "下线该成员全部",
                                fontSize = 12.sp,
                            )
                        }
                    }
                }
            }
        }
    }
}

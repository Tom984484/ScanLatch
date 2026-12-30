package com.scanlatch.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.scanlatch.app.data.PolicyTemplate

/**
 * Pick a template (or clear back to the v1 compatible default).
 *
 * The option list is height-capped and scrollable so a long template list can
 * never stretch the dialog off-screen; each option is a full-width outlined
 * card with its own hit target.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PolicyPickDialog(
    title: String,
    templates: List<PolicyTemplate>,
    onPick: (String?) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { DialogTitle(title) },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                DialogHintText("选择一个权限模板；模板决定该成员可访问的路径与 HTTP 方法。")
                Spacer(Modifier.height(12.dp))
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    item(key = "__none__") {
                        DialogChoiceCard(
                            title = "不绑定模板（v1 兼容放行）",
                            subtitle = "不套用权限模板，按站点默认规则放行",
                            onClick = { onPick(null) },
                        )
                    }
                    items(templates, key = { it.policyId }) { template ->
                        DialogChoiceCard(
                            title = template.name,
                            subtitle = "${template.policyId} · 引用 ${template.activeGrants} 个授权",
                            accentTitle = true,
                            onClick = { onPick(template.policyId) },
                        )
                    }
                    if (templates.isEmpty()) {
                        item(key = "__empty__") {
                            DialogHintText("暂无模板，可先在「权限模板」中创建")
                        }
                    }
                }
            }
        },
        confirmButton = {
            DialogSecondaryButton(text = "取消", onClick = onDismiss)
        },
    )
}

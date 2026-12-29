package com.scanlatch.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import com.scanlatch.app.data.PolicyTemplate
import com.scanlatch.app.ui.theme.LocalScanLatchColors

/** Pick a template (or clear back to the v1 compatible default). */
@Composable
fun PolicyPickDialog(
    title: String,
    templates: List<PolicyTemplate>,
    onPick: (String?) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalScanLatchColors.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                TextButton(onClick = { onPick(null) }, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "不绑定模板（v1 兼容放行）",
                        color = colors.textSecondary,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                templates.forEach { template ->
                    TextButton(onClick = { onPick(template.policyId) }, modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.fillMaxWidth()) {
                            Text(
                                text = template.name,
                                color = colors.accent,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Text(
                                text = "${template.policyId} · 引用 ${template.activeGrants}",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textSecondary,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
                if (templates.isEmpty()) {
                    Text(
                        text = "暂无模板，可先在「权限模板」中创建",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.textSecondary,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}

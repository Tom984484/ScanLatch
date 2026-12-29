package com.scanlatch.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.scanlatch.app.ui.theme.LocalScanLatchColors

/**
 * Shared AlertDialog building blocks: one consistent typography scale and a
 * clear action hierarchy (filled primary, filled danger, outlined secondary).
 */

@Composable
internal fun DialogTitle(text: String) {
    val colors = LocalScanLatchColors.current
    Text(
        text = text,
        style = MaterialTheme.typography.titleLarge,
        color = colors.textPrimary,
        fontWeight = FontWeight.Bold,
    )
}

@Composable
internal fun DialogBodyText(
    text: String,
    modifier: Modifier = Modifier,
    color: Color? = null,
) {
    val colors = LocalScanLatchColors.current
    Text(
        text = text,
        modifier = modifier,
        style = MaterialTheme.typography.bodyMedium,
        color = color ?: colors.textPrimary,
        lineHeight = 22.sp,
    )
}

@Composable
internal fun DialogHintText(
    text: String,
    modifier: Modifier = Modifier,
    color: Color? = null,
) {
    val colors = LocalScanLatchColors.current
    Text(
        text = text,
        modifier = modifier,
        style = MaterialTheme.typography.bodySmall,
        color = color ?: colors.textSecondary,
        lineHeight = 19.sp,
    )
}

/** Filled primary action (safe / main action). */
@Composable
internal fun DialogPrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val colors = LocalScanLatchColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        contentPadding = PaddingValues(horizontal = 18.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.accent,
            contentColor = colors.onAccent,
        ),
    ) {
        Text(text = text, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
    }
}

/** Filled danger action for destructive confirmations. */
@Composable
internal fun DialogDangerButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val colors = LocalScanLatchColors.current
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        contentPadding = PaddingValues(horizontal = 18.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = colors.danger,
            contentColor = Color.White,
        ),
    ) {
        Text(text = text, fontWeight = FontWeight.Bold, fontSize = 14.sp)
    }
}

/** Outlined secondary / cancel action; visually distinct from the filled primary. */
@Composable
internal fun DialogSecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val colors = LocalScanLatchColors.current
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        contentPadding = PaddingValues(horizontal = 16.dp),
        border = BorderStroke(1.dp, colors.border),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.textPrimary),
    ) {
        Text(text = text, fontWeight = FontWeight.Medium, fontSize = 14.sp, color = colors.textPrimary)
    }
}

/**
 * Tappable option row used by picker dialogs: rounded outlined card, soft
 * background, explicit padding, title/subtitle hierarchy and a trailing chevron
 * so the whole row reads as one clear hit target.
 */
@Composable
internal fun DialogChoiceCard(
    title: String,
    subtitle: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    accentTitle: Boolean = false,
) {
    val colors = LocalScanLatchColors.current
    val shape = RoundedCornerShape(14.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(if (accentTitle) colors.accentSoft else colors.secondarySurface)
            .border(1.dp, if (accentTitle) colors.accentBorder else colors.border, shape)
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = if (accentTitle) colors.accent else colors.textPrimary,
                lineHeight = 19.sp,
            )
            if (subtitle.isNotBlank()) {
                Spacer(Modifier.height(3.dp))
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textSecondary,
                    lineHeight = 17.sp,
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Icon(
            imageVector = Icons.Outlined.ChevronRight,
            contentDescription = null,
            tint = if (accentTitle) colors.accent else colors.textSecondary,
        )
    }
}

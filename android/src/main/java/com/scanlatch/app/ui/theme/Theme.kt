package com.scanlatch.app.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat

data class ScanLatchColors(
    val background: Color,
    val card: Color,
    val secondarySurface: Color,
    val border: Color,
    val accent: Color,
    val accentSoft: Color,
    val accentBorder: Color,
    val onAccent: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val danger: Color,
    val dangerSoft: Color,
    val warning: Color,
    val isDark: Boolean,
)

val LightScanLatchColors = ScanLatchColors(
    background = Color(0xFFF3F8FF),
    card = Color(0xFFFFFFFF),
    secondarySurface = Color(0xFFF6FAFF),
    border = Color(0xFFD3E1F7),
    accent = Color(0xFF0157F7),
    accentSoft = Color(0xFFE7F0FF),
    accentBorder = Color(0xFFA9C6FF),
    onAccent = Color(0xFFFFFFFF),
    textPrimary = Color(0xFF021737),
    textSecondary = Color(0xFF4A5F80),
    danger = Color(0xFFBE123C),
    dangerSoft = Color(0xFFFDECEF),
    warning = Color(0xFF9A5B00),
    isDark = false,
)

val DarkScanLatchColors = ScanLatchColors(
    background = Color(0xFF050B18),
    card = Color(0xFF0B1730),
    secondarySurface = Color(0xFF0F1F3D),
    border = Color(0xFF1E3760),
    accent = Color(0xFF5A9BFF),
    accentSoft = Color(0xFF10294A),
    accentBorder = Color(0xFF244A7D),
    onAccent = Color(0xFF03112B),
    textPrimary = Color(0xFFEAF3FF),
    textSecondary = Color(0xFF9FB6D6),
    danger = Color(0xFFFF8FA3),
    dangerSoft = Color(0xFF3A1622),
    warning = Color(0xFFF5B544),
    isDark = true,
)

val LocalScanLatchColors = staticCompositionLocalOf { LightScanLatchColors }

val MonoNumeric = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
    fontWeight = FontWeight.Medium,
)

private val ScanLatchTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 25.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.3).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 21.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 21.sp,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 13.sp,
        lineHeight = 18.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 15.sp,
        lineHeight = 23.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 21.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 18.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
    ),
)

private fun ScanLatchColors.toColorScheme(dark: Boolean) = if (dark) {
    darkColorScheme(
        primary = accent,
        onPrimary = onAccent,
        primaryContainer = accentSoft,
        onPrimaryContainer = accent,
        secondary = accent,
        onSecondary = onAccent,
        secondaryContainer = accentSoft,
        onSecondaryContainer = accent,
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
        surfaceContainerLowest = card,
        surfaceContainerLow = secondarySurface,
        surfaceContainer = card,
        surfaceContainerHigh = card,
        surfaceContainerHighest = secondarySurface,
        surfaceBright = card,
        surfaceDim = background,
        outline = border,
        outlineVariant = border,
        error = danger,
        onError = Color.White,
        surfaceTint = Color.Transparent,
    )
} else {
    lightColorScheme(
        primary = accent,
        onPrimary = onAccent,
        primaryContainer = accentSoft,
        onPrimaryContainer = accent,
        secondary = accent,
        onSecondary = onAccent,
        secondaryContainer = accentSoft,
        onSecondaryContainer = accent,
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
        surfaceContainerLowest = card,
        surfaceContainerLow = secondarySurface,
        surfaceContainer = card,
        surfaceContainerHigh = card,
        surfaceContainerHighest = secondarySurface,
        surfaceBright = card,
        surfaceDim = background,
        outline = border,
        outlineVariant = border,
        error = danger,
        onError = Color.White,
        surfaceTint = Color.Transparent,
    )
}

@Composable
fun ScanLatchTheme(darkTheme: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val colors = if (darkTheme) DarkScanLatchColors else LightScanLatchColors
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !darkTheme
            controller.isAppearanceLightNavigationBars = !darkTheme
        }
    }
    CompositionLocalProvider(LocalScanLatchColors provides colors) {
        MaterialTheme(
            colorScheme = colors.toColorScheme(darkTheme),
            typography = ScanLatchTypography,
            content = content,
        )
    }
}

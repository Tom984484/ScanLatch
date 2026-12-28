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
    background = Color(0xFFF2F7F5),
    card = Color(0xFFFFFFFF),
    secondarySurface = Color(0xFFF7FBF9),
    border = Color(0xFFD9E7E2),
    accent = Color(0xFF0F766E),
    accentSoft = Color(0xFFE6F4F0),
    accentBorder = Color(0xFFB7E4DA),
    onAccent = Color(0xFFFFFFFF),
    textPrimary = Color(0xFF10231F),
    textSecondary = Color(0xFF526E66),
    danger = Color(0xFFBE123C),
    dangerSoft = Color(0xFFFEF2F4),
    warning = Color(0xFFB45309),
    isDark = false,
)

val DarkScanLatchColors = ScanLatchColors(
    background = Color(0xFF06110F),
    card = Color(0xFF0D1F1B),
    secondarySurface = Color(0xFF102520),
    border = Color(0xFF1E3D36),
    accent = Color(0xFF2DD4BF),
    accentSoft = Color(0xFF123B36),
    accentBorder = Color(0xFF1F5A52),
    onAccent = Color(0xFF042F2C),
    textPrimary = Color(0xFFEFFAF7),
    textSecondary = Color(0xFF94B5AC),
    danger = Color(0xFFFB7185),
    dangerSoft = Color(0xFF3A1C22),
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
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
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
        background = background,
        onBackground = textPrimary,
        surface = card,
        onSurface = textPrimary,
        surfaceVariant = secondarySurface,
        onSurfaceVariant = textSecondary,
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

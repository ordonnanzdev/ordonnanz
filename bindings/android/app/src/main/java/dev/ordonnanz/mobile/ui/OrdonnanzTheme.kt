package dev.ordonnanz.mobile.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp

private val LightColors = lightColorScheme(
    primary = Color(0xFF1F5F8B),
    onPrimary = Color(0xFFFFFBF5),
    primaryContainer = Color(0xFFD4E7F7),
    onPrimaryContainer = Color(0xFF0B2B40),
    secondary = Color(0xFF4B6358),
    onSecondary = Color(0xFFFFFBF5),
    background = Color(0xFFF7F5F0),
    onBackground = Color(0xFF1B1D1B),
    surface = Color(0xFFFFFBF5),
    onSurface = Color(0xFF1B1D1B),
    error = Color(0xFFA33A2B),
    onError = Color(0xFFFFFBF5),
)

private val OrdonnanzShapes = Shapes(
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(14.dp),
    large = RoundedCornerShape(20.dp),
)

/** Calm Material 3 tokens shared by every app screen. */
@Composable
fun OrdonnanzTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LightColors,
        shapes = OrdonnanzShapes,
        content = content,
    )
}
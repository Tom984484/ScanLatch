# Keep system entry points that are instantiated by class name (Android
# framework, launcher shortcuts, Quick Settings tile) for release minification.
-keep class com.scanlatch.app.MainActivity { *; }
-keep class com.scanlatch.app.ScanLatchTileService { *; }
-keep class com.scanlatch.app.ScanLatchTileService$Companion { *; }

# Keep kotlinx.serialization-free JSON/OkHttp usage simple for release minification.
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

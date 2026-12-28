# Keep kotlinx.serialization-free JSON/OkHttp usage simple for release minification.
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

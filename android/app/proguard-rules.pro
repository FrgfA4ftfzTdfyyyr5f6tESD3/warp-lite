-keep class com.warplite.app.WarpCore { *; }
-keepclassmembers class android.net.VpnService {
    public boolean protect(int);
}

# The fixture calls the raw JNI method to exercise rejection of aliased arrays.
-keepclassmembers class me.really.cose.NativeBridge {
    public static final me.really.cose.NativeBridge INSTANCE;
}

# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

# Native code resolves these exact symbols in a minified application.
-keep,includedescriptorclasses class me.really.cose.NativeBridge {
    native <methods>;
}
-keep class me.really.cose.NativeSigner {
    int sign(byte[], byte[]);
}
-keepclassmembers class * implements me.really.cose.CoseMLDSASigner {
    byte[] sign(byte[]);
}

# The lite runtime resolves generated fields by name.
-keepclassmembers class me.really.cose.internal.wire.Sign1Proto$* extends com.google.protobuf.GeneratedMessageLite {
    <fields>;
}

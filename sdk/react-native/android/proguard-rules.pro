# uniffi's Kotlin bindings call libzcrypt_react_native through JNA, which finds its classes,
# methods and structure fields by name at run time. R8 must keep them.
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class uniffi.zcrypt_react_native.** { *; }
-dontwarn java.awt.**

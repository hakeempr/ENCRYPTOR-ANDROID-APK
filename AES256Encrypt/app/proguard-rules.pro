# Keep all javax.crypto classes (AES, PBKDF2, etc.)
-keep class javax.crypto.** { *; }
-keep class javax.crypto.spec.** { *; }
-keep class java.security.** { *; }

# Keep CryptoEngine intact — never obfuscate crypto logic
-keep class com.example.aes256encrypt.CryptoEngine { *; }

# Keep MainActivity's ActivityResultLauncher fields
-keep class com.example.aes256encrypt.MainActivity { *; }

# Suppress warnings about missing classes trimmed by shrinkResources
-dontwarn javax.naming.**
-dontwarn org.ietf.jgss.**
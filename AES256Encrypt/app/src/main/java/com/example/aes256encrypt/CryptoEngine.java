package com.example.aes256encrypt;

// ── All required imports ───────────────────────────────────────────────────
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class CryptoEngine {

    private static final String KEY_ALGORITHM    = "PBKDF2WithHmacSHA256";
    private static final String CIPHER_ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final int    KEY_LENGTH       = 256;
    private static final int    ITERATIONS       = 600_000;
    private static final int    SALT_LENGTH      = 16;
    private static final int    IV_LENGTH        = 16;

    /** Encrypts plaintext bytes. Returns: salt(16) + IV(16) + ciphertext */
    public static byte[] encrypt(byte[] plaintext, char[] password) throws Exception {
        byte[] salt = generateRandom(SALT_LENGTH);
        byte[] iv   = generateRandom(IV_LENGTH);

        SecretKey key = deriveKey(password, salt);
        Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
        byte[] ciphertext = cipher.doFinal(plaintext);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(salt);
        out.write(iv);
        out.write(ciphertext);
        return out.toByteArray();
    }

    /** Decrypts. Input must have salt(16) + IV(16) prefix produced by encrypt(). */
    public static byte[] decrypt(byte[] data, char[] password) throws Exception {
        byte[] salt       = Arrays.copyOfRange(data, 0, SALT_LENGTH);
        byte[] iv         = Arrays.copyOfRange(data, SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(data, SALT_LENGTH + IV_LENGTH, data.length);

        SecretKey key = deriveKey(password, salt);
        Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
        return cipher.doFinal(ciphertext);
    }

    private static SecretKey deriveKey(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LENGTH);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KEY_ALGORITHM);
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        spec.clearPassword();
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static byte[] generateRandom(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
}
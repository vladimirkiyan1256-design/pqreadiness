package com.example.legacy;

import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;

public final class LegacyCrypto {
    public byte[] digest(byte[] input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(input);
    }

    public byte[] encrypt(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "DES"));
        return cipher.doFinal(data);
    }

    public Signature signer() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }

    public SSLContext context() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }
}

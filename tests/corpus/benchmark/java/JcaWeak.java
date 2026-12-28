import javax.crypto.Cipher;

public class JcaWeak {
    public Cipher weakCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
}

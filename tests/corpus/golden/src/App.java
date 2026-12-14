import javax.crypto.Cipher;

public class App {
    public Cipher weak() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
}

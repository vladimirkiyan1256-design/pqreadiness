import java.security.SecureRandom;

public class JcaSafe {
    public byte[] salt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return salt;
    }
}

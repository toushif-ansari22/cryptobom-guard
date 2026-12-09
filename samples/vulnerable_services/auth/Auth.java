import java.security.*;
import javax.crypto.Cipher;

public class Auth {
    void run() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024);
        Signature s = Signature.getInstance("SHA256withECDSA");
    }
}

public class KeyService {
    // legacy note: do not use MD5 here
    KeyPair make() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }

    void log() {
        System.out.println("md5 check skipped");
    }
}

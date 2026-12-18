package xyz.catuns.spring.jwt.autoconfigure;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/** Test keys, and PEM files for jwt.keys.* properties. */
final class Keys {

    static final String SECRET = "test-secret-key-at-least-32-bytes-long!!";

    private Keys() {
    }

    static KeyPair rsa() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    static KeyPair ec() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Writes the private key as PKCS#8 PEM and returns a file: location. */
    static String privateKeyFile(Path dir, String name, KeyPair keyPair) {
        return write(dir.resolve(name), "PRIVATE KEY", keyPair.getPrivate().getEncoded());
    }

    static String publicKeyFile(Path dir, String name, KeyPair keyPair) {
        return write(dir.resolve(name), "PUBLIC KEY", keyPair.getPublic().getEncoded());
    }

    private static String write(Path file, String type, byte[] der) {
        String pem = "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
                + "\n-----END " + type + "-----\n";
        try {
            Files.writeString(file, pem);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
        return "file:" + file.toAbsolutePath();
    }
}

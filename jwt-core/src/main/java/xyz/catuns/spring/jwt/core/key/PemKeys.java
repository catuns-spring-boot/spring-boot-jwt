package xyz.catuns.spring.jwt.core.key;

import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads RSA and EC keys from PEM text: PKCS#8 private keys ({@code BEGIN PRIVATE KEY}), X.509
 * public keys ({@code BEGIN PUBLIC KEY}) and certificates ({@code BEGIN CERTIFICATE}).
 */
public final class PemKeys {

    private static final Pattern BLOCK = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]+)-----([A-Za-z0-9+/=\\s]+)-----END \\1-----");
    private static final List<String> ALGORITHMS = List.of("RSA", "EC");

    private PemKeys() {
    }

    /** Reads a PKCS#8 private key. */
    public static PrivateKey privateKey(String pem) {
        byte[] der = block(pem, "PRIVATE KEY");
        for (String algorithm : ALGORITHMS) {
            try {
                return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next algorithm
            }
        }
        throw new IllegalArgumentException("Not an RSA or EC private key");
    }

    /** Reads an X.509 public key, or the public key of a certificate. */
    public static PublicKey publicKey(String pem) {
        Matcher matcher = BLOCK.matcher(pem);
        if (matcher.find() && matcher.group(1).equals("CERTIFICATE")) {
            try {
                return CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(decode(matcher.group(2))))
                        .getPublicKey();
            } catch (GeneralSecurityException ex) {
                throw new IllegalArgumentException("Invalid certificate", ex);
            }
        }
        byte[] der = block(pem, "PUBLIC KEY");
        for (String algorithm : ALGORITHMS) {
            try {
                return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(der));
            } catch (GeneralSecurityException ignored) {
                // try the next algorithm
            }
        }
        throw new IllegalArgumentException("Not an RSA or EC public key");
    }

    /**
     * Reads a key pair. The public key may be left out for RSA, whose private key holds it; EC needs it.
     */
    public static KeyPair keyPair(String privateKeyPem, String publicKeyPem) {
        PrivateKey privateKey = privateKey(privateKeyPem);
        if (publicKeyPem != null && !publicKeyPem.isBlank()) {
            return new KeyPair(publicKey(publicKeyPem), privateKey);
        }
        if (privateKey instanceof RSAPrivateCrtKey rsa) {
            try {
                PublicKey publicKey = KeyFactory.getInstance("RSA")
                        .generatePublic(new RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent()));
                return new KeyPair(publicKey, privateKey);
            } catch (GeneralSecurityException ex) {
                throw new IllegalArgumentException("Could not derive the RSA public key", ex);
            }
        }
        throw new IllegalArgumentException("An EC private key needs its public key as well");
    }

    private static byte[] block(String pem, String type) {
        if (pem == null) {
            throw new IllegalArgumentException("No PEM given");
        }
        Matcher matcher = BLOCK.matcher(pem);
        while (matcher.find()) {
            if (matcher.group(1).equals(type)) {
                return decode(matcher.group(2));
            }
            if (matcher.group(1).endsWith("PRIVATE KEY") && type.equals("PRIVATE KEY")) {
                throw new IllegalArgumentException("Found a '" + matcher.group(1) + "'; convert it to PKCS#8 with "
                        + "'openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem'");
            }
        }
        throw new IllegalArgumentException("No '-----BEGIN " + type + "-----' block found");
    }

    private static byte[] decode(String base64) {
        return Base64.getMimeDecoder().decode(base64);
    }
}

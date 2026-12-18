package xyz.catuns.spring.jwt.core.key;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.security.oauth2.jose.jws.JwsAlgorithm;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The key a service signs its tokens with, and the keys its tokens are verified with: the signing
 * key and, while keys rotate, the previous ones.
 * <p>
 * An RSA or EC key pair is the choice for tokens that other services verify: its public keys are
 * published as a JWK set and the private key never leaves the service. An HMAC secret has to be
 * shared with every service that verifies the tokens, so it suits a single service.
 */
public final class JwtKeys {

    /** HMAC secrets shorter than this are rejected (RFC 7518, section 3.2). */
    public static final int MIN_SECRET_BYTES = 32;
    /** RSA keys shorter than this are rejected. */
    public static final int MIN_RSA_BITS = 2048;

    private final JWK signingKey;
    private final List<JWK> verificationKeys;
    private final JwsAlgorithm algorithm;

    private JwtKeys(JWK signingKey, List<JWK> verificationKeys, JwsAlgorithm algorithm) {
        this.signingKey = signingKey;
        this.verificationKeys = List.copyOf(verificationKeys);
        this.algorithm = algorithm;
    }

    /**
     * Signs with an HMAC secret of at least 256 bits: HS256, or HS384 and HS512 for secrets of 48
     * and 64 bytes or more.
     *
     * @param keyId the key id, or {@code null} for the key's thumbprint
     */
    public static JwtKeys secret(String secret, String keyId) {
        OctetSequenceKey key = secretKey(secret, keyId);
        return new JwtKeys(key, List.of(key), macAlgorithm(key));
    }

    /**
     * Signs with an RSA (RS256, at least 2048 bits) or EC (ES256, ES384 or ES512, by curve) key pair.
     *
     * @param keyId the key id, or {@code null} for the public key's thumbprint
     */
    public static JwtKeys keyPair(KeyPair keyPair, String keyId) {
        requireMatching(keyPair);
        JWK key = switch (keyPair.getPrivate()) {
            case RSAPrivateKey rsa -> withKeyId(new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                    .privateKey(rsa).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256), keyId);
            case ECPrivateKey ec -> {
                Curve curve = Curve.forECParameterSpec(ec.getParams());
                yield withKeyId(new ECKey.Builder(curve, (ECPublicKey) keyPair.getPublic())
                        .privateKey(ec).keyUse(KeyUse.SIGNATURE).algorithm(ecAlgorithm(curve)), keyId);
            }
            default -> throw new IllegalArgumentException("Not an RSA or EC key pair");
        };
        return new JwtKeys(key, List.of(key.toPublicJWK()), algorithm(key));
    }

    /**
     * Keeps verifying tokens signed with a previous public key while keys rotate. Publish the new
     * key first; drop the previous one once its tokens have expired.
     *
     * @param keyId the previous key's id, or {@code null} for its thumbprint
     */
    public JwtKeys withPreviousKey(PublicKey publicKey, String keyId) {
        JWK previous = switch (publicKey) {
            case RSAPublicKey rsa -> withKeyId(new RSAKey.Builder(requireRsaSize(rsa))
                    .keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256), keyId);
            case ECPublicKey ec -> {
                Curve curve = Curve.forECParameterSpec(ec.getParams());
                yield withKeyId(new ECKey.Builder(curve, ec)
                        .keyUse(KeyUse.SIGNATURE).algorithm(ecAlgorithm(curve)), keyId);
            }
            default -> throw new IllegalArgumentException("Not an RSA or EC public key");
        };
        return withPrevious(previous);
    }

    /** Keeps verifying tokens signed with a previous HMAC secret while secrets rotate. */
    public JwtKeys withPreviousSecret(String secret, String keyId) {
        return withPrevious(secretKey(secret, keyId));
    }

    private JwtKeys withPrevious(JWK previous) {
        if (isAsymmetric() == previous instanceof OctetSequenceKey) {
            throw new IllegalArgumentException("A previous key must be of the same kind as the signing key");
        }
        if (verificationKeys.stream().anyMatch(key -> key.getKeyID().equals(previous.getKeyID()))) {
            throw new IllegalArgumentException("Duplicate key id '" + previous.getKeyID() + "'");
        }
        List<JWK> keys = new ArrayList<>(verificationKeys);
        keys.add(previous);
        return new JwtKeys(signingKey, keys, algorithm);
    }

    /** The algorithm tokens are signed with. */
    public JwsAlgorithm algorithm() {
        return algorithm;
    }

    /** The signing key's id, written into each token's {@code kid} header. */
    public String keyId() {
        return signingKey.getKeyID();
    }

    /** Whether these are RSA or EC keys, whose public part can be published. */
    public boolean isAsymmetric() {
        return !(signingKey instanceof OctetSequenceKey);
    }

    /** The public keys, for a JWK set endpoint; empty for HMAC secrets, which must stay secret. */
    public JWKSet publicJwkSet() {
        return isAsymmetric() ? new JWKSet(verificationKeys) : new JWKSet();
    }

    /** An encoder that signs with the signing key. */
    public JwtEncoder encoder() {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(signingKey)));
    }

    /**
     * A decoder that checks signatures against the signing and previous keys. It checks nothing
     * else; set validators (issuer, timestamps, audience) on it.
     */
    public NimbusJwtDecoder decoder() {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        Set<JWSAlgorithm> algorithms = new java.util.HashSet<>();
        for (JWK key : verificationKeys) {
            algorithms.add((JWSAlgorithm) key.getAlgorithm());
        }
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(algorithms,
                new ImmutableJWKSet<>(new JWKSet(verificationKeys))));
        // Claims are checked by the decoder's validators
        processor.setJWTClaimsSetVerifier((claims, context) -> { });
        return new NimbusJwtDecoder(processor);
    }

    @Override
    public String toString() {
        return "JwtKeys[algorithm=" + algorithm.getName() + ", keyId=" + keyId()
                + ", verificationKeys=" + verificationKeys.size() + "]";
    }

    static OctetSequenceKey secretKey(String secret, String keyId) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("missing secret");
        }
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException("secret must be at least 256 bits (" + MIN_SECRET_BYTES
                    + " bytes), was " + bytes.length + " bytes");
        }
        JWSAlgorithm algorithm = bytes.length >= 64 ? JWSAlgorithm.HS512
                : bytes.length >= 48 ? JWSAlgorithm.HS384 : JWSAlgorithm.HS256;
        OctetSequenceKey.Builder builder = new OctetSequenceKey.Builder(
                new SecretKeySpec(bytes, "Hmac" + algorithm.getName().replace("HS", "SHA")))
                .keyUse(KeyUse.SIGNATURE).algorithm(algorithm);
        return (OctetSequenceKey) withKeyId(builder, keyId);
    }

    private static JWK withKeyId(Object builder, String keyId) {
        try {
            return switch (builder) {
                case RSAKey.Builder rsa -> keyId == null ? rsa.keyIDFromThumbprint().build() : rsa.keyID(keyId).build();
                case ECKey.Builder ec -> keyId == null ? ec.keyIDFromThumbprint().build() : ec.keyID(keyId).build();
                case OctetSequenceKey.Builder oct -> keyId == null ? oct.keyIDFromThumbprint().build() : oct.keyID(keyId).build();
                default -> throw new IllegalArgumentException("Unsupported key");
            };
        } catch (JOSEException ex) {
            throw new IllegalArgumentException("Could not compute the key id", ex);
        }
    }

    private static JWSAlgorithm ecAlgorithm(Curve curve) {
        if (Curve.P_256.equals(curve)) {
            return JWSAlgorithm.ES256;
        }
        if (Curve.P_384.equals(curve)) {
            return JWSAlgorithm.ES384;
        }
        if (Curve.P_521.equals(curve)) {
            return JWSAlgorithm.ES512;
        }
        throw new IllegalArgumentException("Unsupported EC curve " + curve + ": use P-256, P-384 or P-521");
    }

    private static RSAPublicKey requireRsaSize(RSAPublicKey key) {
        if (key.getModulus().bitLength() < MIN_RSA_BITS) {
            throw new IllegalArgumentException("RSA keys must be at least " + MIN_RSA_BITS + " bits, was "
                    + key.getModulus().bitLength());
        }
        return key;
    }

    /** Signs and verifies a test message, so a private key and the wrong public key fail at startup. */
    private static void requireMatching(KeyPair keyPair) {
        String algorithm = switch (keyPair.getPrivate()) {
            case RSAPrivateKey ignored -> {
                if (!(keyPair.getPublic() instanceof RSAPublicKey rsa)) {
                    throw new IllegalArgumentException("The public key is not an RSA key");
                }
                requireRsaSize(rsa);
                yield "SHA256withRSA";
            }
            case ECPrivateKey ignored -> {
                if (!(keyPair.getPublic() instanceof ECPublicKey)) {
                    throw new IllegalArgumentException("The public key is not an EC key");
                }
                yield "SHA256withECDSA";
            }
            default -> throw new IllegalArgumentException("Not an RSA or EC key pair");
        };
        try {
            byte[] message = "jwt-keys".getBytes(StandardCharsets.UTF_8);
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(keyPair.getPrivate());
            signer.update(message);
            byte[] signature = signer.sign();
            Signature verifier = Signature.getInstance(algorithm);
            verifier.initVerify(keyPair.getPublic());
            verifier.update(message);
            if (!verifier.verify(signature)) {
                throw new IllegalArgumentException("The public key does not match the private key");
            }
        } catch (GeneralSecurityException ex) {
            throw new IllegalArgumentException("The public key does not match the private key", ex);
        }
    }

    private static JwsAlgorithm macAlgorithm(JWK key) {
        return MacAlgorithm.from(key.getAlgorithm().getName());
    }

    private static JwsAlgorithm algorithm(JWK key) {
        return SignatureAlgorithm.from(key.getAlgorithm().getName());
    }
}

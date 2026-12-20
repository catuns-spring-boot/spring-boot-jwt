package xyz.catuns.spring.jwt.test;

import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import java.util.function.Consumer;

/**
 * A stand-in for an identity provider or another service, with its own RSA key: trust it in a test,
 * then sign tokens as it would. It tests authorities presets and service-to-service calls without
 * the real issuer.
 * <pre>{@code
 * static final TestIssuer KEYCLOAK = TestIssuer.create("https://keycloak.test/realms/shop");
 *
 * @Bean TrustedIssuer keycloak() {
 *     return KEYCLOAK.trust().audiences(List.of("orders")).authorities(AuthoritiesPreset.KEYCLOAK.converter()).build();
 * }
 *
 * String token = KEYCLOAK.token("alice", "orders",
 *         claims -> claims.claim("realm_access", Map.of("roles", List.of("admin"))));
 * }</pre>
 */
public final class TestIssuer {

    private final String issuer;
    private final JwtKeys keys;
    private final TokenIssuer tokens;

    private TestIssuer(String issuer, JwtKeys keys) {
        this.issuer = issuer;
        this.keys = keys;
        this.tokens = new TokenIssuer(keys, issuer, Duration.ofHours(1));
    }

    /** An issuer with a new 2048-bit RSA key. */
    public static TestIssuer create(String issuer) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            return new TestIssuer(issuer, JwtKeys.keyPair(keyPair, null));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("RSA is not available", ex);
        }
    }

    /** An issuer with these keys, such as a secret shared with the application. */
    public static TestIssuer of(String issuer, JwtKeys keys) {
        return new TestIssuer(issuer, keys);
    }

    /** Trust in this issuer's keys; set the audiences and authorities, then build. */
    public TrustedIssuer.Builder trust() {
        return TrustedIssuer.builder(issuer).keys(keys);
    }

    /** A token for a subject, meant for an audience, with no other claims. */
    public String token(String subject, String audience) {
        return token(subject, audience, claims -> { });
    }

    /**
     * A token for a subject, meant for an audience, with the claims this issuer would add, such as
     * {@code scope} or {@code realm_access}.
     */
    public String token(String subject, String audience, Consumer<JwtClaimsSet.Builder> claims) {
        TokenRequest request = TokenRequest.of(subject, List.of()).withAudiences(List.of(audience));
        return tokens.issue(request, builder -> {
            builder.claims(all -> all.remove(TokenIssuer.AUTHORITIES_CLAIM));
            claims.accept(builder);
        }).value();
    }

    /** This issuer's id, the {@code iss} of its tokens. */
    public String issuer() {
        return issuer;
    }

    /** This issuer's keys. */
    public JwtKeys keys() {
        return keys;
    }
}

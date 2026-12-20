package xyz.catuns.spring.jwt.test;

import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;

/**
 * Real tokens of the application under test, signed by its own {@link TokenIssuer}: they pass the
 * whole security filter chain, signature and audience included. In a {@code @SpringBootTest} it is
 * a bean whenever the application issues tokens ({@code jwt.keys} and {@code jwt.issuer}).
 * <pre>{@code
 * mockMvc.perform(get("/api/orders").with(bearer(tokens.user("alice", "ROLE_ADMIN"))))
 * }</pre>
 */
public final class TestTokens {

    private final TokenIssuer issuer;

    public TestTokens(TokenIssuer issuer) {
        if (issuer == null) {
            throw new IllegalArgumentException("TestTokens needs the application's TokenIssuer");
        }
        this.issuer = issuer;
    }

    /** A token for a user of this service, with these authorities, such as {@code ROLE_ADMIN}. */
    public String user(String subject, String... authorities) {
        return token(TokenRequest.of(subject, List.of(authorities)));
    }

    /** A token meant for another service: this service must reject it. */
    public String forAudience(String audience, String subject, String... authorities) {
        return token(TokenRequest.of(subject, List.of(authorities)).withAudiences(List.of(audience)));
    }

    /** A token that expired an hour ago. */
    public String expired(String subject, String... authorities) {
        Instant now = Instant.now();
        return token(TokenRequest.of(subject, List.of(authorities)), claims -> claims
                .issuedAt(now.minus(Duration.ofHours(2)))
                .expiresAt(now.minus(Duration.ofHours(1))));
    }

    /** A token for a request. */
    public String token(TokenRequest request) {
        return issuer.issue(request).value();
    }

    /** A token for a request, with changes to its claims, such as an extra claim. */
    public String token(TokenRequest request, Consumer<JwtClaimsSet.Builder> claims) {
        return issuer.issue(request, claims).value();
    }

    /** The application's issuer. */
    public TokenIssuer issuer() {
        return issuer;
    }
}

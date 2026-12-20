package xyz.catuns.spring.jwt.client;

import xyz.catuns.spring.jwt.core.token.JwtToken;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Short-lived tokens that this service signs to call one other service.
 * <p>
 * Each token has this service's id as {@code iss} and {@code sub}, the called service's id as its
 * only {@code aud}, and the scopes as a space-separated {@code scope} claim. The called service
 * trusts this service's keys (its JWK set), checks that it is the audience, and reads the scopes as
 * {@code SCOPE_} authorities, the same as a client credentials token from an identity provider.
 * A token is reused until shortly before it expires.
 */
public final class ServiceTokenProvider {

    /** Service tokens are short-lived by default. */
    public static final Duration DEFAULT_EXPIRATION = Duration.ofMinutes(5);

    private static final Duration MAX_REFRESH_BEFORE = Duration.ofMinutes(1);

    private final TokenIssuer issuer;
    private final String audience;
    private final List<String> scopes;
    private final Duration expiration;
    private final Duration refreshBefore;
    private final Clock clock;

    private volatile JwtToken token;

    public ServiceTokenProvider(TokenIssuer issuer, String audience, Collection<String> scopes) {
        this(issuer, audience, scopes, DEFAULT_EXPIRATION, Clock.systemUTC());
    }

    /**
     * @param issuer     signs the tokens as this service
     * @param audience   the called service's id, its {@code jwt.issuer}
     * @param scopes     the scopes to ask for; empty for none
     * @param expiration how long each token is valid
     * @param clock      the time, also used by the issuer
     */
    public ServiceTokenProvider(TokenIssuer issuer, String audience, Collection<String> scopes,
                                Duration expiration, Clock clock) {
        if (issuer == null) {
            throw new IllegalArgumentException("A service token needs this service's TokenIssuer");
        }
        if (audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("A service token needs the audience: the called service's id");
        }
        if (expiration == null || expiration.isNegative() || expiration.isZero()) {
            throw new IllegalArgumentException("The service token expiration must be positive, was " + expiration);
        }
        this.issuer = issuer;
        this.audience = audience;
        this.scopes = scopes == null ? List.of() : List.copyOf(scopes);
        this.expiration = expiration;
        Duration fifth = expiration.dividedBy(5);
        this.refreshBefore = fifth.compareTo(MAX_REFRESH_BEFORE) < 0 ? fifth : MAX_REFRESH_BEFORE;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** A valid token, issued anew when the last one is about to expire. */
    public JwtToken token() {
        JwtToken current = token;
        if (current != null && isFresh(current)) {
            return current;
        }
        synchronized (this) {
            current = token;
            if (current == null || !isFresh(current)) {
                current = issue();
                token = current;
            }
            return current;
        }
    }

    private boolean isFresh(JwtToken token) {
        return clock.instant().isBefore(token.expiresAt().minus(refreshBefore));
    }

    private JwtToken issue() {
        Instant now = clock.instant();
        TokenRequest request = TokenRequest.of(issuer.issuer(), List.of()).withAudiences(List.of(audience));
        return issuer.issue(request, claims -> {
            claims.expiresAt(now.plus(expiration));
            claims.claims(all -> all.remove(TokenIssuer.AUTHORITIES_CLAIM));
            if (!scopes.isEmpty()) {
                claims.claim("scope", String.join(" ", new ArrayList<>(scopes)));
            }
        });
    }

    /** The called service's id. */
    public String audience() {
        return audience;
    }

    /** The scopes each token asks for. */
    public List<String> scopes() {
        return scopes;
    }

    /** How long each token is valid. */
    public Duration expiration() {
        return expiration;
    }
}

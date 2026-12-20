package xyz.catuns.spring.jwt.core.token;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import xyz.catuns.spring.jwt.core.key.JwtKeys;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Issues signed tokens for this service.
 * <p>
 * Each token has {@code iss} (this service's id), {@code sub}, {@code aud}, {@code iat},
 * {@code exp}, a random {@code jti} and an {@code authorities} claim (a list of authority names,
 * such as {@code ROLE_ADMIN}). Its audience is this service's own id unless the request names
 * others: a token for another service must name that service, which rejects any other audience.
 */
public final class TokenIssuer {

    /** The claim that holds the authorities, as a list of strings. */
    public static final String AUTHORITIES_CLAIM = "authorities";

    private final JwtKeys keys;
    private final JwtEncoder encoder;
    private final String issuer;
    private final Duration expiration;
    private final List<JwtClaimsCustomizer> customizers;
    private final Clock clock;

    public TokenIssuer(JwtKeys keys, String issuer, Duration expiration) {
        this(keys, issuer, expiration, List.of(), Clock.systemUTC());
    }

    public TokenIssuer(JwtKeys keys, String issuer, Duration expiration,
                       List<JwtClaimsCustomizer> customizers, Clock clock) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("A token issuer needs this service's issuer id");
        }
        if (expiration == null || expiration.isNegative() || expiration.isZero()) {
            throw new IllegalArgumentException("The token expiration must be positive, was " + expiration);
        }
        this.keys = keys;
        this.encoder = keys.encoder();
        this.issuer = issuer;
        this.expiration = expiration;
        this.customizers = List.copyOf(customizers);
        this.clock = clock;
    }

    /** Issues a token for an authenticated user. */
    public JwtToken issue(Authentication authentication) {
        return issue(TokenRequest.of(authentication), claims -> { });
    }

    /** Issues a token for a request. */
    public JwtToken issue(TokenRequest request) {
        return issue(request, claims -> { });
    }

    /**
     * Issues a token for a request, with the caller's own changes to its claims, applied last.
     */
    public JwtToken issue(TokenRequest request, Consumer<JwtClaimsSet.Builder> claims) {
        Instant now = clock.instant();
        JwtClaimsSet.Builder builder = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(request.subject())
                .audience(request.audiences().isEmpty() ? List.of(issuer) : request.audiences())
                .issuedAt(now)
                .expiresAt(now.plus(expiration))
                .id(UUID.randomUUID().toString())
                .claim(AUTHORITIES_CLAIM, new ArrayList<>(request.authorities()));
        for (JwtClaimsCustomizer customizer : customizers) {
            customizer.customize(builder, request);
        }
        claims.accept(builder);

        JwsHeader header = JwsHeader.with(keys.algorithm()).keyId(keys.keyId()).type("JWT").build();
        Jwt jwt = encoder.encode(JwtEncoderParameters.from(header, builder.build()));
        return new JwtToken(jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt());
    }

    /** This service's issuer id. */
    public String issuer() {
        return issuer;
    }

    /** How long tokens are valid. */
    public Duration expiration() {
        return expiration;
    }
}

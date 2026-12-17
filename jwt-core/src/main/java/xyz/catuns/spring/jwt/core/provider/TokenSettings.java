package xyz.catuns.spring.jwt.core.provider;

import java.time.Duration;

/**
 * What a {@link SimpleTokenProvider} needs to sign and check tokens. The {@code jwt.*} configuration
 * properties implement it; {@link #of} builds one in code.
 *
 * @since 2.0.0
 */
public interface TokenSettings {

    /** Expiration when none is configured. */
    Duration DEFAULT_EXPIRATION = Duration.ofHours(10);

    /** HMAC signing key, at least {@value SimpleTokenProvider#MIN_SECRET_BITS} bits. */
    String secret();

    /** Issuer put in tokens and required of the tokens read; {@code null} for none. */
    String issuer();

    /** How long a token is valid. */
    Duration expiration();

    static TokenSettings of(String secret, String issuer, Duration expiration) {
        record Settings(String secret, String issuer, Duration expiration) implements TokenSettings {
        }
        return new Settings(secret, issuer, expiration == null ? DEFAULT_EXPIRATION : expiration);
    }
}

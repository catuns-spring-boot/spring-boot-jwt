package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import xyz.catuns.spring.jwt.core.exception.JwtSecurityException;
import xyz.catuns.spring.jwt.core.provider.SimpleTokenProvider;
import xyz.catuns.spring.jwt.core.provider.TokenSettings;

import java.time.Duration;

/**
 * Token signing settings.
 *
 * @param enabled    Turn on the JWT auto-configuration: token provider, security chain,
 *                   authentication and exception handling.
 * @param secret     HMAC signing key, at least 256 bits (32 bytes). Required unless the
 *                   application defines its own TokenProvider<Authentication>.
 * @param issuer     Issuer put in tokens and required of the tokens read. None by default.
 * @param expiration How long a token is valid.
 */
@ConfigurationProperties(prefix = JwtProperties.PREFIX)
public record JwtProperties(
        @DefaultValue("true") boolean enabled,
        String secret,
        String issuer,
        @DefaultValue("10h") Duration expiration
) implements TokenSettings {

    public static final String PREFIX = "jwt";

    public JwtProperties {
        if (secret != null && !secret.isEmpty()) {
            requireValidSecret(secret);
        }
        if (expiration == null || expiration.isZero() || expiration.isNegative()) {
            throw new IllegalArgumentException(PREFIX + ".expiration must be positive, was " + expiration);
        }
    }

    /**
     * @throws IllegalStateException naming {@code jwt.secret} if the secret is missing or too short
     */
    public static void requireValidSecret(String secret) {
        try {
            SimpleTokenProvider.requireValidSecret(secret);
        } catch (JwtSecurityException ex) {
            throw new IllegalStateException(
                    "Invalid jwt.secret: %s. Set jwt.secret to a random value of at least %d bits (%d bytes)."
                            .formatted(ex.getMessage(), SimpleTokenProvider.MIN_SECRET_BITS,
                                    SimpleTokenProvider.MIN_SECRET_BITS / 8), ex);
        }
    }

    /** Never prints the secret: the auto-configuration logs these settings. */
    @Override
    public String toString() {
        return "JwtProperties[enabled=%s, secret=%s, issuer=%s, expiration=%s]"
                .formatted(enabled, secret == null ? null : "******", issuer, expiration);
    }
}

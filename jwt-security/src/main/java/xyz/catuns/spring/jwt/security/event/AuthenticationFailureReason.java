package xyz.catuns.spring.jwt.security.event;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthenticationToken;

import java.util.Locale;

/**
 * Why a credential was rejected, for metrics, audit events and logs: never for the response, which
 * does not say why. The values are a fixed set, so they make safe metric tags.
 */
public enum AuthenticationFailureReason {

    /** The token has expired. */
    EXPIRED,
    /** The token is not valid yet ({@code nbf} or {@code iat} in the future). */
    NOT_YET_VALID,
    /** The token is meant for another service. */
    INVALID_AUDIENCE,
    /** The token's issuer is not trusted, or does not match the keys that verified it. */
    UNTRUSTED_ISSUER,
    /** The signature does not verify, or no trusted key matches it. */
    INVALID_SIGNATURE,
    /** The token is not a JWT. */
    MALFORMED,
    /** The token has been revoked, such as at logout. */
    REVOKED,
    /** The API key is unknown or expired. */
    INVALID_API_KEY,
    /** A login with a wrong username or password. */
    INVALID_CREDENTIALS,
    /** A login or refresh for an account that is disabled, locked or expired. */
    ACCOUNT_UNAVAILABLE,
    /** The refresh token is unknown, expired or revoked. */
    INVALID_REFRESH_TOKEN,
    /** A refresh token was used twice: its whole family is revoked. */
    REFRESH_TOKEN_REUSED,
    /** Any other reason. */
    INVALID_TOKEN;

    /** The value as a metric tag, such as {@code invalid-audience}. */
    public String tag() {
        return name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    /** The reason of a failure. */
    public static AuthenticationFailureReason of(AuthenticationException exception, Authentication authentication) {
        if (authentication instanceof ApiKeyAuthenticationToken) {
            return INVALID_API_KEY;
        }
        for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
            if (cause instanceof JwtValidationException validation) {
                return ofValidation(validation);
            }
            if (cause instanceof BadJwtException bad) {
                return ofMessage(bad.getMessage());
            }
        }
        return ofMessage(exception.getMessage());
    }

    private static AuthenticationFailureReason ofValidation(JwtValidationException validation) {
        for (OAuth2Error error : validation.getErrors()) {
            String description = error.getDescription() == null ? "" : error.getDescription();
            if (description.startsWith("Jwt expired")) {
                return EXPIRED;
            }
            if (description.startsWith("Jwt used before")) {
                return NOT_YET_VALID;
            }
            if (description.contains("not meant for this service") || description.contains("aud claim")) {
                return INVALID_AUDIENCE;
            }
            if (description.contains("iss claim")) {
                return UNTRUSTED_ISSUER;
            }
            if (description.contains("has been revoked")) {
                return REVOKED;
            }
        }
        return INVALID_TOKEN;
    }

    private static AuthenticationFailureReason ofMessage(String message) {
        String text = message == null ? "" : message.toLowerCase(Locale.ROOT);
        if (text.contains("invalid issuer") || text.contains("missing issuer")) {
            return UNTRUSTED_ISSUER;
        }
        if (text.contains("signature") || text.contains("no matching key")) {
            return INVALID_SIGNATURE;
        }
        if (text.contains("malformed") || text.contains("serialization") || text.contains("parse")) {
            return MALFORMED;
        }
        return INVALID_TOKEN;
    }
}

package xyz.catuns.spring.jwt.core.token;

import java.time.Instant;

/**
 * A signed token and when it was issued and expires.
 *
 * @param value     the compact JWT, without a {@code Bearer} prefix
 * @param issuedAt  when it was issued
 * @param expiresAt when it expires
 */
public record JwtToken(String value, Instant issuedAt, Instant expiresAt) {

    @Override
    public String toString() {
        return "JwtToken[issuedAt=" + issuedAt + ", expiresAt=" + expiresAt + "]";
    }
}

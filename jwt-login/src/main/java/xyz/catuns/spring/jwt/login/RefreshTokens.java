package xyz.catuns.spring.jwt.login;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

/**
 * Issues and rotates refresh tokens. A token is 32 random bytes; only its SHA-256 is stored. Each
 * refresh uses the token and issues the next one of the same family. A token used twice means it
 * leaked: the whole family is revoked, so neither the thief nor the user can go on without logging
 * in again.
 */
public final class RefreshTokens {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokens.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * A token and what it is stored as.
     *
     * @param value  the token, for the client
     * @param stored its stored form
     */
    public record Issued(String value, RefreshToken stored) {

        @Override
        public String toString() {
            return "Issued[value=******, stored=" + stored + "]";
        }
    }

    private final RefreshTokenStore store;
    private final Duration expiration;
    private final Clock clock;

    public RefreshTokens(RefreshTokenStore store, Duration expiration, Clock clock) {
        if (expiration == null || expiration.isNegative() || expiration.isZero()) {
            throw new IllegalArgumentException("The refresh token expiration must be positive, was " + expiration);
        }
        this.store = store;
        this.expiration = expiration;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    /** The first token of a new login. */
    public Issued issue(String username) {
        return issue(username, UUID.randomUUID().toString());
    }

    /**
     * Uses a token and issues the next one of its family.
     *
     * @throws InvalidRefreshTokenException if the token is unknown, expired, revoked or used
     */
    public Issued rotate(String value) {
        RefreshToken token = use(value);
        return issue(token.username(), token.familyId());
    }

    /**
     * Uses a token without issuing the next one.
     *
     * @return the used token, for its username and family
     * @throws InvalidRefreshTokenException if the token is unknown, expired, revoked or used
     */
    public RefreshToken use(String value) {
        if (value == null || value.isBlank()) {
            throw new InvalidRefreshTokenException("Invalid refresh token", false);
        }
        Instant now = clock.instant();
        String hash = ApiKeys.hash(value);
        RefreshToken token = store.findByHash(hash)
                .orElseThrow(() -> new InvalidRefreshTokenException("Invalid refresh token", false));
        if (token.revoked() || !now.isBefore(token.expiresAt())) {
            throw new InvalidRefreshTokenException("Invalid refresh token", false);
        }
        if (!store.markUsed(hash, now)) {
            store.revokeFamily(token.familyId());
            log.warn("A refresh token of '{}' was used twice: its login (family {}) is revoked",
                    token.username(), token.familyId());
            throw new InvalidRefreshTokenException("Refresh token reused", true);
        }
        return token;
    }

    /** Revokes the family of a token, such as at logout. An unknown token is ignored. */
    public void revoke(String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        store.findByHash(ApiKeys.hash(value)).ifPresent(token -> store.revokeFamily(token.familyId()));
    }

    /** Revokes a family, such as when its account was disabled. */
    public void revokeFamily(String familyId) {
        store.revokeFamily(familyId);
    }

    /** How long each token is valid. */
    public Duration expiration() {
        return expiration;
    }

    /** The next token of a family, after {@link #use(String)}. */
    public Issued issueInFamily(String username, String familyId) {
        return issue(username, familyId);
    }

    private Issued issue(String username, String familyId) {
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String value = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        Instant now = clock.instant();
        RefreshToken stored = new RefreshToken(ApiKeys.hash(value), familyId, username, now, now.plus(expiration),
                null, false);
        store.save(stored);
        return new Issued(value, stored);
    }
}

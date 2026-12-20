package xyz.catuns.spring.jwt.login;

import xyz.catuns.spring.jwt.core.trust.RevokedTokens;

import java.time.Instant;

/** Access tokens revoked before they expire, by {@code jti}; kept until they would have expired. */
public interface RevokedTokenStore extends RevokedTokens {

    void revoke(String jti, Instant expiresAt);

    /** Forgets the revocations of tokens that expired before this time. */
    void deleteExpired(Instant before);
}

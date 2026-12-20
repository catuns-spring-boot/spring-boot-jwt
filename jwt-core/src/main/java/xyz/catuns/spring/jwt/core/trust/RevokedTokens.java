package xyz.catuns.spring.jwt.core.trust;

/**
 * Tokens revoked before they expire, by their {@code jti}, such as at logout. A trusted issuer with
 * revocations rejects them.
 */
@FunctionalInterface
public interface RevokedTokens {

    /** Whether the token with this {@code jti} has been revoked. */
    boolean isRevoked(String jti);
}

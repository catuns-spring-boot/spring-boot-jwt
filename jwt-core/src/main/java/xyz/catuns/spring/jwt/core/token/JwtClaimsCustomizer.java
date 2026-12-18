package xyz.catuns.spring.jwt.core.token;

import org.springframework.security.oauth2.jwt.JwtClaimsSet;

/**
 * Adds claims to every token a {@link TokenIssuer} issues. Runs after the standard claims are set
 * and before the caller's own changes.
 */
@FunctionalInterface
public interface JwtClaimsCustomizer {

    /**
     * @param claims  the claims being built
     * @param request what the token is issued for
     */
    void customize(JwtClaimsSet.Builder claims, TokenRequest request);
}

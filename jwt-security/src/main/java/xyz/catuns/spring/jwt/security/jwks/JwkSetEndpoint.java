package xyz.catuns.spring.jwt.security.jwks;

import com.nimbusds.jose.jwk.JWKSet;

/**
 * The public keys this service publishes, and where. Other services verify its tokens with them.
 *
 * @param path   the request path, usually {@code /.well-known/jwks.json}
 * @param jwkSet the public keys; must not hold private or secret keys
 */
public record JwkSetEndpoint(String path, JWKSet jwkSet) {

    public JwkSetEndpoint {
        if (path == null || !path.startsWith("/")) {
            throw new IllegalArgumentException("The JWK set path must start with '/', was " + path);
        }
        if (jwkSet.getKeys().stream().anyMatch(key -> key.isPrivate())) {
            throw new IllegalArgumentException("A published JWK set must hold public keys only");
        }
    }
}

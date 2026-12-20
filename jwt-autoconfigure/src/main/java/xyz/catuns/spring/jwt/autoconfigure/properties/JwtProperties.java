package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.core.io.Resource;
import xyz.catuns.spring.jwt.core.trust.AuthoritiesPreset;

import java.time.Duration;
import java.util.List;

/**
 * Tokens this service issues and accepts.
 *
 * @param enabled    Turn on the JWT auto-configuration.
 * @param issuer     This service's issuer id, such as https://orders.internal. Tokens it issues carry
 *                   it as iss, and as aud unless they are meant for another service. Required to
 *                   issue tokens.
 * @param expiration How long issued tokens are valid.
 * @param keys       The key this service signs its tokens with.
 * @param jwks       Publishing this service's public keys.
 * @param trust      Issuers whose tokens this service accepts.
 */
@ConfigurationProperties(prefix = JwtProperties.PREFIX)
public record JwtProperties(
        @DefaultValue("true") boolean enabled,
        String issuer,
        @DefaultValue("1h") Duration expiration,
        @DefaultValue Keys keys,
        @DefaultValue Jwks jwks,
        @DefaultValue Trust trust
) {

    public static final String PREFIX = "jwt";

    public JwtProperties {
        if (expiration == null || expiration.isNegative() || expiration.isZero()) {
            throw new IllegalArgumentException(PREFIX + ".expiration must be positive, was " + expiration);
        }
    }

    /** Whether a signing key is configured. */
    public boolean hasSigningKey() {
        return keys.secret() != null || keys.privateKey() != null;
    }

    /**
     * @param secret     HMAC secret of at least 256 bits. Only for tokens this service alone
     *                   verifies; use private-key for tokens other services verify.
     * @param privateKey PKCS#8 PEM private key (RSA of at least 2048 bits, or EC P-256, P-384 or
     *                   P-521), such as file:/run/secrets/jwt-key.pem.
     * @param publicKey  PEM public key that goes with private-key. Optional for RSA.
     * @param keyId      Key id written into each token's kid header. Defaults to the key's thumbprint.
     * @param previous   Keys that tokens are still verified with while keys rotate.
     */
    public record Keys(String secret, Resource privateKey, Resource publicKey, String keyId,
                       List<PreviousKey> previous) {

        public Keys {
            previous = previous == null ? List.of() : List.copyOf(previous);
            if (secret != null && privateKey != null) {
                throw new IllegalArgumentException(PREFIX + ".keys: set secret or private-key, not both");
            }
        }

        @Override
        public String toString() {
            return "Keys[secret=" + (secret == null ? null : "******") + ", privateKey=" + privateKey
                    + ", publicKey=" + publicKey + ", keyId=" + keyId + ", previous=" + previous.size() + "]";
        }
    }

    /**
     * @param keyId     The previous key's id.
     * @param publicKey The previous PEM public key, when signing with a private key.
     * @param secret    The previous HMAC secret, when signing with a secret.
     */
    public record PreviousKey(String keyId, Resource publicKey, String secret) {

        @Override
        public String toString() {
            return "PreviousKey[keyId=" + keyId + "]";
        }
    }

    /**
     * @param enabled Serve this service's public keys, so other services can verify its tokens.
     *                Never serves an HMAC secret.
     * @param path    Path of the JWK set.
     */
    public record Jwks(@DefaultValue("true") boolean enabled,
                       @DefaultValue("/.well-known/jwks.json") String path) {
    }

    /**
     * @param self    Accept the tokens this service issues.
     * @param issuers Other issuers whose tokens this service accepts: identity providers and other
     *                services.
     */
    public record Trust(@DefaultValue("true") boolean self, List<Issuer> issuers) {

        public Trust {
            issuers = issuers == null ? List.of() : List.copyOf(issuers);
        }
    }

    /**
     * @param issuer         Issuer id, compared with each token's iss.
     * @param issuerUri      Discover the keys from the issuer's OpenID configuration.
     * @param jwkSetUri      Read the keys from a JWK set, such as another service's
     *                       /.well-known/jwks.json.
     * @param publicKey      One PEM public key.
     * @param secret         HMAC secret shared with the issuer, such as a 1.x service's jwt.secret.
     * @param audiences      Audiences a token must name one of. Defaults to jwt.issuer, this
     *                       service's own id.
     * @param authorities    Where tokens carry their authorities.
     * @param principalClaim Claim that names the principal.
     */
    public record Issuer(String issuer, String issuerUri, String jwkSetUri, Resource publicKey, String secret,
                         List<String> audiences, @DefaultValue Authorities authorities,
                         @DefaultValue("sub") String principalClaim) {

        @Override
        public String toString() {
            return "Issuer[issuer=" + issuer + ", issuerUri=" + issuerUri + ", jwkSetUri=" + jwkSetUri
                    + ", publicKey=" + publicKey + ", secret=" + (secret == null ? null : "******")
                    + ", audiences=" + audiences + "]";
        }
    }

    /**
     * Where a trusted issuer's tokens carry their authorities: a preset, or one claim.
     *
     * @param preset   Authorities of a common issuer: scope (scope or scp, with SCOPE_; the default),
     *                 authorities (services that use this library), keycloak, auth0 or entra.
     *                 Scopes get SCOPE_ and roles ROLE_ with every preset.
     * @param claim    One claim, or dotted path to a nested claim, that holds the authorities,
     *                 instead of a preset.
     * @param prefix   Prefix of each authority read from the claim. Defaults to SCOPE_ for the scope
     *                 claim, and none otherwise.
     * @param clientId Keycloak client whose roles (resource_access.client-id.roles) are read too,
     *                 with the keycloak preset.
     */
    public record Authorities(AuthoritiesPreset preset, String claim, String prefix, String clientId) {

        public Authorities {
            if (preset != null && claim != null) {
                throw new IllegalArgumentException("set authorities.preset or authorities.claim, not both");
            }
            if (prefix != null && claim == null) {
                throw new IllegalArgumentException("authorities.prefix goes with authorities.claim");
            }
            if (clientId != null && preset != AuthoritiesPreset.KEYCLOAK) {
                throw new IllegalArgumentException("authorities.client-id is only read by the keycloak preset");
            }
        }
    }
}

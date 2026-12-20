package xyz.catuns.spring.jwt.core.trust;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;
import xyz.catuns.spring.jwt.core.key.JwtKeys;

import java.security.Key;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * An issuer whose tokens this service accepts, and how to read them.
 * <p>
 * A token is accepted when its {@code iss} is this issuer's id, its signature verifies, it has not
 * expired, and, when audiences are set, its {@code aud} names one of them. Services that call each
 * other set the audience to the receiving service's id, so a token meant for one service cannot be
 * replayed to another.
 *
 * @param issuer         the issuer id, compared with each token's {@code iss}
 * @param decoder        verifies the signature and claims
 * @param authorities    reads the authorities from a verified token
 * @param principalClaim the claim that names the principal, usually {@code sub}
 */
public record TrustedIssuer(String issuer, JwtDecoder decoder,
                            Converter<Jwt, Collection<GrantedAuthority>> authorities,
                            String principalClaim) {

    /** Asymmetric algorithms accepted from JWK sets and public keys. HMAC is never accepted there. */
    static final List<SignatureAlgorithm> ASYMMETRIC_ALGORITHMS = List.of(
            SignatureAlgorithm.RS256, SignatureAlgorithm.RS384, SignatureAlgorithm.RS512,
            SignatureAlgorithm.PS256, SignatureAlgorithm.PS384, SignatureAlgorithm.PS512,
            SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, SignatureAlgorithm.ES512);

    public TrustedIssuer {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalArgumentException("A trusted issuer needs an issuer id");
        }
        if (decoder == null) {
            throw new IllegalArgumentException("Trusted issuer '" + issuer + "' needs a decoder");
        }
        authorities = authorities == null ? AuthoritiesPreset.SCOPE.converter() : authorities;
        principalClaim = principalClaim == null || principalClaim.isBlank() ? "sub" : principalClaim;
    }

    public static Builder builder(String issuer) {
        return new Builder(issuer);
    }

    public static final class Builder {

        private final String issuer;
        private Supplier<NimbusJwtDecoder> decoder;
        private boolean remote;
        private List<String> audiences = List.of();
        private Converter<Jwt, Collection<GrantedAuthority>> authorities;
        private String principalClaim;
        private RevokedTokens revocations;

        private Builder(String issuer) {
            this.issuer = issuer;
        }

        /** This service's own keys: its own tokens, verified locally. */
        public Builder keys(JwtKeys keys) {
            return decoder(keys::decoder, false);
        }

        /** Discovers the JWK set from the issuer's OpenID configuration, on first use. */
        public Builder issuerUri(String issuerUri) {
            return decoder(() -> (NimbusJwtDecoder) JwtDecoders.fromIssuerLocation(issuerUri), true);
        }

        /** Reads public keys from a JWK set, such as another service's {@code /.well-known/jwks.json}. */
        public Builder jwkSetUri(String jwkSetUri) {
            return decoder(() -> NimbusJwtDecoder.withJwkSetUri(jwkSetUri)
                    .jwsAlgorithms(algorithms -> algorithms.addAll(ASYMMETRIC_ALGORITHMS))
                    .build(), true);
        }

        /** One RSA or EC public key. */
        public Builder publicKey(PublicKey publicKey) {
            return decoder(() -> verifyingOnly(publicKey), false);
        }

        /** An HMAC secret shared with the issuer, such as a 1.x service's {@code jwt.secret}. */
        public Builder secret(String secret) {
            JwtKeys keys = JwtKeys.secret(secret, null);
            return decoder(keys::decoder, false);
        }

        /** The audiences a token must name one of; empty to accept any audience. */
        public Builder audiences(Collection<String> audiences) {
            this.audiences = audiences == null ? List.of() : List.copyOf(audiences);
            return this;
        }

        public Builder authorities(Converter<Jwt, Collection<GrantedAuthority>> authorities) {
            this.authorities = authorities;
            return this;
        }

        public Builder principalClaim(String principalClaim) {
            this.principalClaim = principalClaim;
            return this;
        }

        /** Rejects tokens whose {@code jti} has been revoked, such as at logout. */
        public Builder revocations(RevokedTokens revocations) {
            this.revocations = revocations;
            return this;
        }

        public TrustedIssuer build() {
            if (decoder == null) {
                throw new IllegalArgumentException("Trusted issuer '" + issuer
                        + "' needs one of issuer-uri, jwk-set-uri, public-key or secret");
            }
            Supplier<NimbusJwtDecoder> source = decoder;
            OAuth2TokenValidator<Jwt> validator = validator(issuer, audiences, revocations);
            Supplier<JwtDecoder> configured = () -> {
                NimbusJwtDecoder nimbus = source.get();
                nimbus.setJwtValidator(validator);
                return nimbus;
            };
            // Remote keys are fetched on first use, so a down issuer does not stop this service starting
            JwtDecoder jwtDecoder = remote ? new SupplierJwtDecoder(configured) : configured.get();
            return new TrustedIssuer(issuer, jwtDecoder, authorities, principalClaim);
        }

        private Builder decoder(Supplier<NimbusJwtDecoder> decoder, boolean remote) {
            if (this.decoder != null) {
                throw new IllegalArgumentException("Trusted issuer '" + issuer
                        + "' must set only one of issuer-uri, jwk-set-uri, public-key or secret");
            }
            this.decoder = decoder;
            this.remote = remote;
            return this;
        }
    }

    /** Verifies with one public key, whatever the token's {@code kid}: the key is configured, not looked up. */
    private static NimbusJwtDecoder verifyingOnly(PublicKey publicKey) {
        Set<JWSAlgorithm> algorithms = new HashSet<>();
        for (SignatureAlgorithm algorithm : ASYMMETRIC_ALGORITHMS) {
            boolean rsa = algorithm.getName().startsWith("RS") || algorithm.getName().startsWith("PS");
            if (rsa == publicKey instanceof RSAPublicKey) {
                algorithms.add(JWSAlgorithm.parse(algorithm.getName()));
            }
        }
        if (!(publicKey instanceof RSAPublicKey) && !(publicKey instanceof ECPublicKey)) {
            throw new IllegalArgumentException("Not an RSA or EC public key");
        }
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        processor.setJWSKeySelector((header, context) ->
                algorithms.contains(header.getAlgorithm()) ? List.<Key>of(publicKey) : List.of());
        processor.setJWTClaimsSetVerifier((claims, context) -> { });
        return new NimbusJwtDecoder(processor);
    }

    static OAuth2TokenValidator<Jwt> validator(String issuer, List<String> audiences, RevokedTokens revocations) {
        List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();
        validators.add(JwtValidators.createDefaultWithIssuer(issuer));
        if (!audiences.isEmpty()) {
            validators.add(audienceValidator(audiences));
        }
        if (revocations != null) {
            OAuth2Error revoked = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "The token has been revoked", null);
            validators.add(jwt -> jwt.getId() != null && revocations.isRevoked(jwt.getId())
                    ? OAuth2TokenValidatorResult.failure(revoked) : OAuth2TokenValidatorResult.success());
        }
        return new DelegatingOAuth2TokenValidator<>(validators);
    }

    private static OAuth2TokenValidator<Jwt> audienceValidator(List<String> audiences) {
        OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
                "The token is not meant for this service", null);
        return jwt -> {
            List<String> tokenAudiences = jwt.getAudience();
            if (tokenAudiences != null && tokenAudiences.stream().anyMatch(audiences::contains)) {
                return OAuth2TokenValidatorResult.success();
            }
            return OAuth2TokenValidatorResult.failure(error);
        };
    }
}

package xyz.catuns.spring.jwt.autoconfigure;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.AnyNestedCondition;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ConfigurationCondition;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.io.Resource;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtProperties;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.key.PemKeys;
import xyz.catuns.spring.jwt.core.token.JwtClaimsCustomizer;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.trust.AuthoritiesPreset;
import xyz.catuns.spring.jwt.core.trust.ClaimAuthoritiesConverter;
import xyz.catuns.spring.jwt.core.trust.RevokedTokens;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Keys, the token issuer and the trusted issuers.
 * <ul>
 *     <li>{@link JwtKeys} from {@code jwt.keys.secret} or {@code jwt.keys.private-key}</li>
 *     <li>{@link TokenIssuer}, when there are keys; it needs {@code jwt.issuer}</li>
 *     <li>{@link TrustedIssuers}: this service itself, {@code jwt.trust.issuers}, and any
 *     {@link TrustedIssuer} beans</li>
 * </ul>
 */
@AutoConfiguration
@EnableConfigurationProperties(JwtProperties.class)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
public class JwtAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtAutoConfiguration.class);

    private final JwtProperties properties;

    public JwtAutoConfiguration(JwtProperties properties) {
        this.properties = properties;
        log.debug("Registering JwtAutoConfiguration {}", properties);
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnSigningKey.class)
    public JwtKeys jwtKeys() {
        JwtProperties.Keys keys = properties.keys();
        try {
            JwtKeys jwtKeys;
            if (keys.secret() != null) {
                jwtKeys = JwtKeys.secret(keys.secret(), keys.keyId());
                for (JwtProperties.PreviousKey previous : keys.previous()) {
                    jwtKeys = jwtKeys.withPreviousSecret(previous.secret(), previous.keyId());
                }
            } else {
                jwtKeys = JwtKeys.keyPair(PemKeys.keyPair(read(keys.privateKey()), read(keys.publicKey())), keys.keyId());
                for (JwtProperties.PreviousKey previous : keys.previous()) {
                    jwtKeys = jwtKeys.withPreviousKey(PemKeys.publicKey(read(previous.publicKey())), previous.keyId());
                }
            }
            log.debug("Signing tokens with {}", jwtKeys);
            return jwtKeys;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("Invalid jwt.keys: " + ex.getMessage(), ex);
        }
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(JwtKeys.class)
    public TokenIssuer tokenIssuer(JwtKeys keys, ObjectProvider<JwtClaimsCustomizer> customizers,
                                   ObjectProvider<Clock> clock) {
        if (properties.issuer() == null || properties.issuer().isBlank()) {
            throw new IllegalStateException("Set jwt.issuer to this service's id, such as https://orders.internal, "
                    + "to issue tokens");
        }
        return new TokenIssuer(keys, properties.issuer(), properties.expiration(),
                customizers.orderedStream().toList(), clock.getIfAvailable(Clock::systemUTC));
    }

    @Bean
    @ConditionalOnMissingBean
    public TrustedIssuers trustedIssuers(ObjectProvider<JwtKeys> keys, ObjectProvider<TrustedIssuer> beans,
                                         ObjectProvider<RevokedTokens> revocations) {
        List<TrustedIssuer> issuers = new ArrayList<>();
        JwtKeys ownKeys = keys.getIfAvailable();
        if (properties.trust().self() && ownKeys != null && properties.issuer() != null) {
            issuers.add(TrustedIssuer.builder(properties.issuer())
                    .keys(ownKeys)
                    .audiences(List.of(properties.issuer()))
                    .authorities(AuthoritiesPreset.AUTHORITIES.converter())
                    .revocations(revocations.getIfUnique())
                    .build());
        }
        for (JwtProperties.Issuer issuer : properties.trust().issuers()) {
            issuers.add(trustedIssuer(issuer));
        }
        beans.orderedStream().forEach(issuers::add);
        try {
            TrustedIssuers trusted = new TrustedIssuers(issuers);
            if (trusted.isEmpty()) {
                log.warn("No trusted issuers: every bearer token will be rejected. Set jwt.keys and jwt.issuer, "
                        + "or jwt.trust.issuers");
            }
            return trusted;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("Invalid jwt.trust: " + ex.getMessage(), ex);
        }
    }

    private TrustedIssuer trustedIssuer(JwtProperties.Issuer issuer) {
        String name = issuer.issuer();
        try {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("issuer is required");
            }
            TrustedIssuer.Builder builder = TrustedIssuer.builder(name).principalClaim(issuer.principalClaim());
            if (issuer.issuerUri() != null) {
                builder.issuerUri(issuer.issuerUri());
            }
            if (issuer.jwkSetUri() != null) {
                builder.jwkSetUri(issuer.jwkSetUri());
            }
            if (issuer.publicKey() != null) {
                builder.publicKey(PemKeys.publicKey(read(issuer.publicKey())));
            }
            if (issuer.secret() != null) {
                builder.secret(issuer.secret());
            }
            List<String> audiences = issuer.audiences();
            if (audiences == null) {
                audiences = properties.issuer() == null ? List.of() : List.of(properties.issuer());
            }
            if (audiences.isEmpty()) {
                log.warn("Tokens from '{}' are accepted for any audience: set jwt.issuer or its audiences", name);
            }
            builder.audiences(audiences);
            builder.authorities(authorities(issuer.authorities()));
            return builder.build();
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("Invalid jwt.trust.issuers entry '" + name + "': " + ex.getMessage(), ex);
        }
    }

    private static Converter<Jwt, Collection<GrantedAuthority>> authorities(JwtProperties.Authorities authorities) {
        if (authorities.claim() != null) {
            String prefix = authorities.prefix() != null ? authorities.prefix()
                    : authorities.claim().equals("scope") ? "SCOPE_" : "";
            return new ClaimAuthoritiesConverter(authorities.claim(), prefix);
        }
        AuthoritiesPreset preset = authorities.preset() == null ? AuthoritiesPreset.SCOPE : authorities.preset();
        return preset.converter(authorities.clientId());
    }

    private static String read(Resource resource) {
        if (resource == null) {
            return null;
        }
        try {
            return resource.getContentAsString(StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new IllegalArgumentException("Could not read " + resource + ": " + ex.getMessage(), ex);
        }
    }

    /** {@code jwt.keys.secret} or {@code jwt.keys.private-key} is set. */
    static class OnSigningKey extends AnyNestedCondition {

        OnSigningKey() {
            super(ConfigurationCondition.ConfigurationPhase.REGISTER_BEAN);
        }

        @ConditionalOnProperty(prefix = "jwt.keys", name = "secret")
        static class Secret {
        }

        @ConditionalOnProperty(prefix = "jwt.keys", name = "private-key")
        static class PrivateKey {
        }
    }
}

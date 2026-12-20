package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtProperties;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.JwtClaimsCustomizer;
import xyz.catuns.spring.jwt.core.token.JwtToken;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;

import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtAutoConfigurationTest {

    static final String ORDERS = "https://orders.internal";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JwtAutoConfiguration.class));

    @TempDir
    Path dir;

    private static String issue(TokenIssuer issuer, String subject) {
        return issuer.issue(TokenRequest.of(subject, List.of("ROLE_USER"))).value();
    }

    @Test
    void noKeys_noIssuer_onlyTrust() {
        runner.run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(JwtKeys.class).doesNotHaveBean(TokenIssuer.class);
            assertThat(context.getBean(TrustedIssuers.class).isEmpty()).isTrue();
        });
    }

    @Test
    void secret_issuesTokensThatItTrusts() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS).run(context -> {
            TokenIssuer issuer = context.getBean(TokenIssuer.class);
            assertThat(issuer.expiration()).isEqualTo(Duration.ofHours(1));
            TrustedIssuer self = context.getBean(TrustedIssuers.class).find(ORDERS).orElseThrow();
            Jwt jwt = self.decoder().decode(issue(issuer, "alice"));
            assertThat(jwt.getSubject()).isEqualTo("alice");
            assertThat(self.authorities().convert(jwt)).extracting(Object::toString).containsExactly("ROLE_USER");
        });
    }

    @Test
    void shortSecret_failsAtStartup() {
        runner.withPropertyValues("jwt.keys.secret=short", "jwt.issuer=" + ORDERS).run(context ->
                assertThat(context).getFailure().rootCause().hasMessageContaining("at least 256 bits"));
        runner.withPropertyValues("jwt.keys.secret=short", "jwt.issuer=" + ORDERS).run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("Invalid jwt.keys"));
    }

    @Test
    void keysWithoutIssuer_failAtStartup() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET).run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("Set jwt.issuer"));
    }

    @Test
    void secretAndPrivateKey_failAtStartup() {
        String key = Keys.privateKeyFile(dir, "k.pem", Keys.rsa());
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.keys.private-key=" + key,
                "jwt.issuer=" + ORDERS).run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("set secret or private-key, not both"));
    }

    @Test
    void nonPositiveExpiration_failsAtStartup() {
        runner.withPropertyValues("jwt.expiration=0s").run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("jwt.expiration must be positive"));
    }

    @Test
    void rsaKeyFile_publicKeyDerived() {
        String key = Keys.privateKeyFile(dir, "k.pem", Keys.rsa());
        runner.withPropertyValues("jwt.keys.private-key=" + key, "jwt.keys.key-id=orders-1", "jwt.issuer=" + ORDERS)
                .run(context -> {
                    JwtKeys keys = context.getBean(JwtKeys.class);
                    assertThat(keys.isAsymmetric()).isTrue();
                    assertThat(keys.keyId()).isEqualTo("orders-1");
                    assertThat(keys.publicJwkSet().getKeys()).hasSize(1);
                });
    }

    @Test
    void ecKeyWithoutPublicKey_failsAtStartup() {
        String key = Keys.privateKeyFile(dir, "k.pem", Keys.ec());
        runner.withPropertyValues("jwt.keys.private-key=" + key, "jwt.issuer=" + ORDERS).run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("needs its public key"));
    }

    @Test
    void previousKeys_keepOldTokensValid() {
        KeyPair old = Keys.rsa();
        String oldKey = Keys.privateKeyFile(dir, "old.pem", old);
        String oldPublic = Keys.publicKeyFile(dir, "old.pub", old);
        String newKey = Keys.privateKeyFile(dir, "new.pem", Keys.rsa());
        String[] base = {"jwt.issuer=" + ORDERS};

        String[] oldToken = new String[1];
        runner.withPropertyValues(base).withPropertyValues("jwt.keys.private-key=" + oldKey, "jwt.keys.key-id=old")
                .run(context -> oldToken[0] = issue(context.getBean(TokenIssuer.class), "alice"));

        runner.withPropertyValues(base).withPropertyValues("jwt.keys.private-key=" + newKey, "jwt.keys.key-id=new",
                        "jwt.keys.previous[0].key-id=old", "jwt.keys.previous[0].public-key=" + oldPublic)
                .run(context -> {
                    TrustedIssuer self = context.getBean(TrustedIssuers.class).find(ORDERS).orElseThrow();
                    assertThat(self.decoder().decode(oldToken[0]).getSubject()).isEqualTo("alice");
                    assertThat(context.getBean(JwtKeys.class).publicJwkSet().getKeys()).hasSize(2);
                });
    }

    /** Another service's public key: its tokens are accepted when addressed to this service. */
    @Test
    void trustedIssuer_publicKey_requiresThisServiceAsAudience() {
        KeyPair billingKeys = Keys.rsa();
        TokenIssuer billing = new TokenIssuer(JwtKeys.keyPair(billingKeys, null), "https://billing.internal",
                Duration.ofMinutes(5));
        runner.withPropertyValues("jwt.issuer=" + ORDERS,
                        "jwt.trust.issuers[0].issuer=https://billing.internal",
                        "jwt.trust.issuers[0].public-key=" + Keys.publicKeyFile(dir, "billing.pub", billingKeys))
                .run(context -> {
                    TrustedIssuer trusted = context.getBean(TrustedIssuers.class).find("https://billing.internal").orElseThrow();
                    JwtToken forOrders = billing.issue(TokenRequest.of("billing", List.of()).withAudiences(List.of(ORDERS)));
                    JwtToken forShipping = billing.issue(TokenRequest.of("billing", List.of())
                            .withAudiences(List.of("https://shipping.internal")));
                    assertThat(trusted.decoder().decode(forOrders.value()).getSubject()).isEqualTo("billing");
                    assertThatThrownBy(() -> trusted.decoder().decode(forShipping.value()))
                            .isInstanceOf(JwtValidationException.class);
                });
    }

    @Test
    void trustedIssuer_authoritiesClaim() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=legacy", "jwt.trust.issuers[0].secret=" + Keys.SECRET,
                        "jwt.trust.issuers[0].authorities.claim=authorities")
                .run(context -> {
                    TrustedIssuer legacy = context.getBean(TrustedIssuers.class).find("legacy").orElseThrow();
                    String token = issue(new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), "legacy", Duration.ofMinutes(5)),
                            "carol");
                    // No jwt.issuer: no audience check, so a token for 'legacy' itself is accepted
                    assertThat(legacy.authorities().convert(legacy.decoder().decode(token)))
                            .extracting(Object::toString).containsExactly("ROLE_USER");
                });
    }

    private static List<String> authorities(TrustedIssuer trusted, String token) {
        return trusted.authorities().convert(trusted.decoder().decode(token)).stream()
                .map(Object::toString).toList();
    }

    @Test
    void trustedIssuer_keycloakPreset() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=keycloak", "jwt.trust.issuers[0].secret=" + Keys.SECRET,
                        "jwt.trust.issuers[0].authorities.preset=keycloak",
                        "jwt.trust.issuers[0].authorities.client-id=orders")
                .run(context -> {
                    TrustedIssuer keycloak = context.getBean(TrustedIssuers.class).find("keycloak").orElseThrow();
                    TokenIssuer idp = new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), "keycloak", Duration.ofMinutes(5));
                    String token = idp.issue(TokenRequest.of("alice", List.of()), claims -> claims
                            .claim("realm_access", Map.of("roles", List.of("admin")))
                            .claim("resource_access", Map.of("orders", Map.of("roles", List.of("refund"))))
                            .claim("scope", "openid")).value();
                    assertThat(authorities(keycloak, token)).containsExactly("ROLE_admin", "ROLE_refund", "SCOPE_openid");
                });
    }

    @Test
    void trustedIssuer_defaultsToScopeOrScp() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=entra", "jwt.trust.issuers[0].secret=" + Keys.SECRET)
                .run(context -> {
                    TrustedIssuer entra = context.getBean(TrustedIssuers.class).find("entra").orElseThrow();
                    TokenIssuer idp = new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), "entra", Duration.ofMinutes(5));
                    String token = idp.issue(TokenRequest.of("alice", List.of()), c -> c.claim("scp", "Orders.Read")).value();
                    assertThat(authorities(entra, token)).containsExactly("SCOPE_Orders.Read");
                });
    }

    @Test
    void authorities_presetAndClaim_failsAtStartup() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=x", "jwt.trust.issuers[0].secret=" + Keys.SECRET,
                        "jwt.trust.issuers[0].authorities.preset=auth0", "jwt.trust.issuers[0].authorities.claim=roles")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("set authorities.preset or authorities.claim, not both"));
    }

    @Test
    void authorities_clientIdWithoutKeycloak_failsAtStartup() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=x", "jwt.trust.issuers[0].secret=" + Keys.SECRET,
                        "jwt.trust.issuers[0].authorities.preset=entra", "jwt.trust.issuers[0].authorities.client-id=orders")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("authorities.client-id is only read by the keycloak preset"));
    }

    @Test
    void authorities_prefixWithoutClaim_failsAtStartup() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=x", "jwt.trust.issuers[0].secret=" + Keys.SECRET,
                        "jwt.trust.issuers[0].authorities.prefix=ROLE_")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("authorities.prefix goes with authorities.claim"));
    }

    @Test
    void trustedIssuer_withoutKeySource_failsNamingTheEntry() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=https://idp.example").run(context ->
                assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.trust.issuers entry 'https://idp.example'"));
    }

    @Test
    void duplicateIssuer_failsAtStartup() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.trust.issuers[0].issuer=" + ORDERS, "jwt.trust.issuers[0].secret=" + Keys.SECRET)
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining("trusted twice"));
    }

    @Test
    void remoteIssuer_doesNotBlockStartup() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=https://idp.invalid",
                        "jwt.trust.issuers[0].issuer-uri=https://idp.invalid")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void applicationBeans_areUsed() {
        TrustedIssuer extra = TrustedIssuer.builder("extra").secret(Keys.SECRET).build();
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS)
                .withBean(TrustedIssuer.class, () -> extra)
                .withBean(JwtClaimsCustomizer.class, () -> (claims, request) -> claims.claim("tenant", "acme"))
                .run(context -> {
                    TrustedIssuers issuers = context.getBean(TrustedIssuers.class);
                    assertThat(issuers.all()).extracting(TrustedIssuer::issuer).containsExactly(ORDERS, "extra");
                    Jwt jwt = issuers.find(ORDERS).orElseThrow().decoder()
                            .decode(issue(context.getBean(TokenIssuer.class), "alice"));
                    assertThat(jwt.getClaimAsString("tenant")).isEqualTo("acme");
                });
    }

    @Test
    void trustSelfOff_doesNotAcceptOwnTokens() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS, "jwt.trust.self=false")
                .run(context -> assertThat(context.getBean(TrustedIssuers.class).isEmpty()).isTrue());
    }

    @Test
    void toString_hidesSecrets() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.trust.issuers[0].issuer=legacy", "jwt.trust.issuers[0].secret=other-" + Keys.SECRET)
                .run(context -> assertThat(context.getBean(JwtProperties.class).toString())
                        .doesNotContain(Keys.SECRET).contains("******"));
    }

    @Test
    void jwtDisabled_registersNothing() {
        runner.withPropertyValues("jwt.enabled=false", "jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS)
                .run(context -> assertThat(context).doesNotHaveBean(TokenIssuer.class)
                        .doesNotHaveBean(TrustedIssuers.class));
    }
}

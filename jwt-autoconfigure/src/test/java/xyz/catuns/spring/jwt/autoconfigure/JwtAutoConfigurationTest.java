package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.ResolvableType;
import org.springframework.security.core.Authentication;
import xyz.catuns.spring.jwt.auth.AuthTokenProvider;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtProperties;
import xyz.catuns.spring.jwt.core.provider.TokenProvider;

import static org.assertj.core.api.Assertions.assertThat;

class JwtAutoConfigurationTest {

    static final String SECRET = "test-secret-key-at-least-32-bytes-long!!";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JwtAutoConfiguration.class));

    @Test
    void secret_createsAuthTokenProvider() {
        runner.withPropertyValues("jwt.secret=" + SECRET)
                .run(context -> assertThat(context)
                        .hasSingleBean(AuthTokenProvider.class)
                        .hasBean(JwtAutoConfiguration.AUTH_TOKEN_PROVIDER_BEAN_NAME));
    }

    @Test
    void userTokenProvider_backsOff() {
        AuthTokenProvider own = new AuthTokenProvider(SECRET, "own", java.time.Duration.ofMinutes(1));
        runner.withPropertyValues("jwt.secret=" + SECRET)
                .withBean("ownTokenProvider", AuthTokenProvider.class, () -> own)
                .run(context -> {
                    assertThat(context).doesNotHaveBean(JwtAutoConfiguration.AUTH_TOKEN_PROVIDER_BEAN_NAME);
                    assertThat(context.getBeanProvider(ResolvableType.forClassWithGenerics(
                            TokenProvider.class, Authentication.class)).getObject()).isSameAs(own);
                });
    }

    @Test
    void missingSecret_failsAtStartup() {
        runner.run(context -> assertThat(context).hasFailed());
    }

    @Test
    void missingSecret_failureNamesTheProperty() {
        runner.run(context -> assertThat(context).getFailure()
                .hasStackTraceContaining("Invalid jwt.secret"));
    }

    @Test
    void shortSecret_failsAtStartupNamingTheProperty() {
        runner.withPropertyValues("jwt.secret=too-short")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.secret"));
    }

    @Test
    void jwtEnabledFalse_createsNothing() {
        runner.withPropertyValues("jwt.enabled=false")
                .run(context -> assertThat(context)
                        .hasNotFailed()
                        .doesNotHaveBean(AuthTokenProvider.class));
    }

    @Test
    void ownTokenProvider_needsNoSecret() {
        AuthTokenProvider own = new AuthTokenProvider(SECRET, "own", java.time.Duration.ofMinutes(1));
        runner.withBean("ownTokenProvider", AuthTokenProvider.class, () -> own)
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void shortSecret_failsEvenWithOwnTokenProvider() {
        AuthTokenProvider own = new AuthTokenProvider(SECRET, "own", java.time.Duration.ofMinutes(1));
        runner.withPropertyValues("jwt.secret=too-short")
                .withBean("ownTokenProvider", AuthTokenProvider.class, () -> own)
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.secret"));
    }

    @Test
    void defaults() {
        runner.withPropertyValues("jwt.secret=" + SECRET).run(context -> {
            JwtProperties properties = context.getBean(JwtProperties.class);
            assertThat(properties.enabled()).isTrue();
            assertThat(properties.issuer()).isNull();
            assertThat(properties.expiration()).isEqualTo(java.time.Duration.ofHours(10));
        });
    }

    @Test
    void nonPositiveExpiration_failsAtStartupNamingTheProperty() {
        runner.withPropertyValues("jwt.secret=" + SECRET, "jwt.expiration=0s")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("jwt.expiration must be positive"));
    }

    @Test
    void toString_hidesTheSecret() {
        runner.withPropertyValues("jwt.secret=" + SECRET).run(context ->
                assertThat(context.getBean(JwtProperties.class).toString())
                        .doesNotContain(SECRET).contains("secret=******"));
    }
}

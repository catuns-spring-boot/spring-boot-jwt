package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.annotation.Order;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtSecurityProperties;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.JwtToken;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;
import xyz.catuns.spring.jwt.security.configurer.JwtSecurityConfigurer;
import xyz.catuns.spring.jwt.security.jwks.JwkSetEndpoint;

import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.config.Customizer.withDefaults;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The security {@code @EnableJwtSecurity} sets up, as an application sees it. */
class JwtSecurityTest {

    static final String ORDERS = "https://orders.internal";

    static final AutoConfigurations RUNNER_CONFIGURATIONS = AutoConfigurations.of(
            JacksonAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class,
            WebMvcAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
            JwtAutoConfiguration.class, JwtSecurityAutoConfiguration.class);

    static final String[] PROPERTIES = {"jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
            "jwt.security.public-paths=/public/**"};

    static final WebApplicationContextRunner RUNNER = new WebApplicationContextRunner()
            .withConfiguration(RUNNER_CONFIGURATIONS)
            .withPropertyValues(PROPERTIES);

    private final WebApplicationContextRunner runner = RUNNER.withUserConfiguration(App.class);

    @TempDir
    Path dir;

    @Configuration(proxyBeanMethods = false)
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class App {
    }

    @RestController
    static class Endpoints {
        @GetMapping({"/api/hello", "/public/hello", "/admin/hello", "/a/hello", "/b/hello"})
        String hello(Authentication authentication) {
            return authentication == null ? "anonymous" : authentication.getName();
        }

        @PostMapping("/api/hello")
        String post(Authentication authentication) {
            return authentication.getName();
        }

        @GetMapping("/api/bad-credentials")
        void badCredentials() {
            throw new BadCredentialsException("wrong password for alice");
        }

        @GetMapping("/api/denied")
        void denied() {
            throw new AccessDeniedException("not yours");
        }
    }

    static TokenIssuer ownIssuer() {
        return new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), ORDERS, Duration.ofMinutes(5));
    }

    static String token(String user, String... authorities) {
        return ownIssuer().issue(TokenRequest.of(user, List.of(authorities))).value();
    }

    static String bearer(String token) {
        return "Bearer " + token;
    }

    static MockMvc mockMvc(WebApplicationContext context) {
        return MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void noToken_isUnauthorizedWithProblemDetails() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.startsWith("Bearer")))
                .andExpect(header().string("WWW-Authenticate", not(containsString("error="))))
                .andExpect(content().contentType("application/problem+json"))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.title").value("Unauthorized"))
                .andExpect(jsonPath("$.instance").value("/api/hello"))
                .andExpect(jsonPath("$.error").doesNotExist()));
    }

    @Test
    void validToken_isAuthenticated() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/hello").header("Authorization", bearer(token("alice", "ROLE_USER"))))
                .andExpect(status().isOk())
                .andExpect(content().string("alice")));
    }

    @Test
    void invalidToken_saysInvalidTokenButNotWhy() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer("garbage")))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", containsString("error=\"invalid_token\"")))
                .andExpect(jsonPath("$.error").value("invalid_token"))
                .andExpect(jsonPath("$.detail").value("The credentials are invalid")));
    }

    @Test
    void includeMessage_showsWhy() {
        runner.withPropertyValues("jwt.security.problem.include-message=true").run(context -> mockMvc(context)
                .perform(get("/api/hello").header("Authorization", bearer("garbage")))
                .andExpect(jsonPath("$.detail").value(containsString("Invalid JWT serialization"))));
    }

    @Test
    void tokenSignedWithAnotherKey_isUnauthorized() {
        String forged = new TokenIssuer(JwtKeys.secret("another-secret-key-at-least-32-bytes!!!", null), ORDERS,
                Duration.ofMinutes(5)).issue(TokenRequest.of("mallory", List.of("ROLE_ADMIN"))).value();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(forged)))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void untrustedIssuer_isUnauthorized() {
        String foreign = new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), "https://evil.example",
                Duration.ofMinutes(5)).issue(TokenRequest.of("mallory", List.of()).withAudiences(List.of(ORDERS))).value();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(foreign)))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void expiredToken_isUnauthorized() {
        String expired = new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), ORDERS, Duration.ofMinutes(1), List.of(),
                Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC))
                .issue(TokenRequest.of("alice", List.of())).value();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(expired)))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", containsString("invalid_token"))));
    }

    @Test
    void ownTokenForAnotherService_isUnauthorized() {
        String forBilling = ownIssuer().issue(TokenRequest.of("alice", List.of())
                .withAudiences(List.of("https://billing.internal"))).value();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(forBilling)))
                .andExpect(status().isUnauthorized()));
    }

    /** Service to service: billing signs with its own key; orders trusts billing's public key. */
    @Test
    void tokenFromTrustedService_isAuthenticated() {
        KeyPair billingKeys = Keys.rsa();
        TokenIssuer billing = new TokenIssuer(JwtKeys.keyPair(billingKeys, null), "https://billing.internal",
                Duration.ofMinutes(5));
        String token = billing.issue(TokenRequest.of("billing", List.of()).withAudiences(List.of(ORDERS))).value();
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=https://billing.internal",
                        "jwt.trust.issuers[0].public-key=" + Keys.publicKeyFile(dir, "billing.pub", billingKeys))
                .run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token)))
                        .andExpect(status().isOk())
                        .andExpect(content().string("billing")));
    }

    /** Spring Security 7 advertises it in WWW-Authenticate (RFC 9728); it must be served, without a token. */
    @Test
    void protectedResourceMetadata_isServed() {
        runner.run(context -> mockMvc(context).perform(get("/.well-known/oauth-protected-resource"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bearer_methods_supported[0]").value("header")));
    }

    @Test
    void publicPath_needsNoToken() {
        runner.run(context -> mockMvc(context).perform(get("/public/hello"))
                .andExpect(status().isOk())
                .andExpect(content().string("anonymous")));
    }

    @Test
    void post_withToken_needsNoCsrfToken() {
        runner.run(context -> mockMvc(context)
                .perform(post("/api/hello").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isOk()));
    }

    @Test
    void sessions_areNotCreated() {
        runner.run(context -> {
            var result = mockMvc(context)
                    .perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                    .andExpect(status().isOk()).andReturn();
            assertThat(result.getRequest().getSession(false)).isNull();
        });
    }

    @Test
    void customHeaderName() {
        runner.withPropertyValues("jwt.security.bearer.header-name=X-Auth").run(context -> mockMvc(context)
                .perform(get("/api/hello").header("X-Auth", bearer(token("alice"))))
                .andExpect(status().isOk()));
    }

    @Test
    void jwkSet_isServedForRsaKeys_withoutAuthentication() {
        String key = Keys.privateKeyFile(dir, "k.pem", Keys.rsa());
        new WebApplicationContextRunner().withConfiguration(RUNNER_CONFIGURATIONS).withUserConfiguration(App.class)
                .withPropertyValues("jwt.issuer=" + ORDERS, "jwt.keys.private-key=" + key, "jwt.keys.key-id=orders-1")
                .run(context -> mockMvc(context).perform(get("/.well-known/jwks.json"))
                        .andExpect(status().isOk())
                        .andExpect(content().contentType("application/jwk-set+json;charset=UTF-8"))
                        .andExpect(jsonPath("$.keys[0].kid").value("orders-1"))
                        .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                        .andExpect(jsonPath("$.keys[0].d").doesNotExist()));
    }

    @Test
    void jwkSet_isNeverServedForAnHmacSecret() {
        runner.run(context -> {
            assertThat(context.getBeanProvider(JwkSetEndpoint.class).getIfAvailable()).isNull();
            mockMvc(context).perform(get("/.well-known/jwks.json")).andExpect(status().isUnauthorized());
        });
    }

    @Test
    void badCredentialsFromController_isUnauthorized_withoutTheMessage() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/bad-credentials").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(not(containsString("alice")))));
    }

    @Test
    void accessDeniedFromController_isForbidden() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/denied").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.title").value("Forbidden")));
    }

    @Test
    void cors_unknownOriginIsNotAllowedByDefault() {
        runner.run(context -> mockMvc(context).perform(options("/api/hello")
                        .header("Origin", "https://evil.example").header("Access-Control-Request-Method", "GET"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin")));
    }

    @Test
    void cors_allowedOrigin() {
        runner.withPropertyValues("jwt.security.cors.allowed-origins=https://app.example").run(context ->
                mockMvc(context).perform(options("/api/hello")
                                .header("Origin", "https://app.example").header("Access-Control-Request-Method", "GET"))
                        .andExpect(status().isOk())
                        .andExpect(header().string("Access-Control-Allow-Origin", "https://app.example")));
    }

    @Test
    void corsDisabled_startsAndServesRequests() {
        runner.withPropertyValues("jwt.security.cors.enabled=false").run(context -> mockMvc(context)
                .perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isOk()));
    }

    // An application's own chains

    @Configuration(proxyBeanMethods = false)
    static class AdminChain {
        @Bean
        SecurityFilterChain appChain(HttpSecurity http) {
            http.with(JwtSecurityConfigurer.jwt(), withDefaults())
                    .authorizeHttpRequests(auth -> auth
                            .requestMatchers("/admin/**").hasAuthority("ROLE_ADMIN")
                            .anyRequest().authenticated());
            return http.build();
        }
    }

    @Test
    void appChain_withOneLine_getsJwtAuthentication() {
        runner.withUserConfiguration(AdminChain.class).run(context -> {
            assertThat(context).doesNotHaveBean("jwtSecurityFilterChain");
            MockMvc mvc = mockMvc(context);
            mvc.perform(get("/admin/hello").header("Authorization", bearer(token("admin", "ROLE_ADMIN"))))
                    .andExpect(status().isOk());
            mvc.perform(get("/admin/hello").header("Authorization", bearer(token("alice", "ROLE_USER"))))
                    .andExpect(status().isForbidden())
                    .andExpect(header().string("WWW-Authenticate", containsString("insufficient_scope")))
                    .andExpect(jsonPath("$.error").value("insufficient_scope"));
            mvc.perform(get("/admin/hello")).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.status").value(401));
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoChains {
        @Bean
        @Order(1)
        SecurityFilterChain a(HttpSecurity http) {
            return http.securityMatcher("/a/**").with(JwtSecurityConfigurer.jwt(), withDefaults())
                    .authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority("ROLE_A")).build();
        }

        @Bean
        @Order(2)
        SecurityFilterChain b(HttpSecurity http) {
            return http.securityMatcher("/b/**").with(JwtSecurityConfigurer.jwt(), withDefaults())
                    .authorizeHttpRequests(auth -> auth.anyRequest().permitAll()).build();
        }
    }

    @Test
    void twoAppChains_eachGetTheirOwnConfigurer() {
        runner.withUserConfiguration(TwoChains.class).run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(get("/a/hello").header("Authorization", bearer(token("alice", "ROLE_A"))))
                    .andExpect(status().isOk()).andExpect(content().string("alice"));
            mvc.perform(get("/a/hello").header("Authorization", bearer(token("bob"))))
                    .andExpect(status().isForbidden());
            mvc.perform(get("/b/hello")).andExpect(status().isOk()).andExpect(content().string("anonymous"));
            mvc.perform(get("/b/hello").header("Authorization", bearer(token("bob"))))
                    .andExpect(content().string("bob"));
        });
    }

    @Test
    void configurerWithoutEnableJwtSecurity_failsClearly() {
        new WebApplicationContextRunner().withConfiguration(RUNNER_CONFIGURATIONS).withPropertyValues(PROPERTIES)
                .withUserConfiguration(AdminChain.class, Endpoints.class)
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("annotate the application with @EnableJwtSecurity"));
    }

    // Switching it on and off

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class FullApp {
    }

    /** The real imports file and ordering, with every auto-configuration on the test classpath. */
    @Test
    void fullAutoConfiguration_securesTheApplication() {
        // jwt-login is on the test classpath; LoginTest covers it with the full auto-configuration
        new WebApplicationContextRunner().withPropertyValues(PROPERTIES).withPropertyValues("jwt.login.enabled=false")
                .withUserConfiguration(FullApp.class)
                .run(context -> {
                    assertThat(context).hasNotFailed().hasBean("jwtSecurityFilterChain");
                    MockMvc mvc = mockMvc(context);
                    mvc.perform(get("/api/hello")).andExpect(status().isUnauthorized());
                    mvc.perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                            .andExpect(status().isOk());
                });
    }

    @Test
    void withoutEnableJwtSecurity_noJwtChain() {
        RUNNER.withUserConfiguration(Endpoints.class).run(context -> {
            assertThat(context).doesNotHaveBean("jwtSecurityFilterChain").doesNotHaveBean(JwtSecurityProperties.class);
            assertThat(context).hasSingleBean(TokenIssuer.class);
        });
    }

    @Test
    void jwtSecurityDisabled_leavesSpringBootDefaults() {
        runner.withPropertyValues("jwt.security.enabled=false").run(context ->
                assertThat(context).doesNotHaveBean("jwtSecurityFilterChain").hasBean("defaultSecurityFilterChain"));
    }

    @Test
    void jwtDisabled_turnsOffTheJwtChain() {
        runner.withPropertyValues("jwt.enabled=false").run(context ->
                assertThat(context).doesNotHaveBean("jwtSecurityFilterChain").doesNotHaveBean(TokenIssuer.class));
    }

    @Test
    void securityProperties_defaults() {
        runner.run(context -> {
            JwtSecurityProperties properties = context.getBean(JwtSecurityProperties.class);
            assertThat(properties.chain().order()).isEqualTo(JwtSecurityProperties.DEFAULT_CHAIN_ORDER);
            assertThat(properties.bearer().headerName()).isEqualTo("Authorization");
            assertThat(properties.problem().includeMessage()).isFalse();
            assertThat(properties.cors().allowedOrigins()).isEmpty();
        });
    }

    @Test
    void negativeCorsMaxAge_failsAtStartupNamingTheProperty() {
        runner.withPropertyValues("jwt.security.cors.max-age=-1").run(context ->
                assertThat(context).getFailure().hasStackTraceContaining("jwt.security.cors.max-age must not be negative"));
    }

    @Test
    void issuedToken_isAccepted() {
        runner.run(context -> {
            JwtToken token = context.getBean(TokenIssuer.class).issue(TokenRequest.of("dave", List.of()));
            mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token.value())))
                    .andExpect(content().string("dave"));
        });
    }
}

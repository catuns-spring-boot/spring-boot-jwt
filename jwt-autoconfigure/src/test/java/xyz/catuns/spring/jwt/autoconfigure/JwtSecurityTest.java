package xyz.catuns.spring.jwt.autoconfigure;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;
import xyz.catuns.spring.jwt.auth.AuthTokenProvider;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtSecurityProperties;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;
import xyz.catuns.spring.jwt.autoconfigure.exception.JwtExceptionHandlers;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;


import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.config.Customizer.withDefaults;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The filter chain that {@code @EnableJwtSecurity} sets up, as an application sees it. */
class JwtSecurityTest {

    static final String SECRET = "test-secret-key-at-least-32-bytes-long!!";

    static final AuthTokenProvider TOKENS = new AuthTokenProvider(SECRET, null, Duration.ofMinutes(5));

    static final AutoConfigurations RUNNER_CONFIGURATIONS = AutoConfigurations.of(
            JacksonAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class,
            WebMvcAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
            JwtAutoConfiguration.class, JwtExceptionHandlers.class,
            JwtSecurityAutoConfiguration.class, JwtAuthenticationAutoConfiguration.class);

    static final String[] PROPERTIES = {"jwt.secret=" + SECRET, "jwt.security.public-paths=/public/**"};

    static final WebApplicationContextRunner RUNNER = new WebApplicationContextRunner()
            .withConfiguration(RUNNER_CONFIGURATIONS)
            .withPropertyValues(PROPERTIES);

    private final WebApplicationContextRunner runner = RUNNER.withUserConfiguration(App.class);

    @Configuration(proxyBeanMethods = false)
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class App {
    }

    @RestController
    static class Endpoints {
        @GetMapping({"/api/hello", "/public/hello", "/authors", "/auth/me", "/token"})
        String hello(Authentication authentication) {
            return authentication == null ? "anonymous" : authentication.getName();
        }

        @PostMapping("/api/hello")
        String post(Authentication authentication) {
            return authentication.getName();
        }
    }

    static String token(String user, String... roles) {
        return TOKENS.generate(new UsernamePasswordAuthenticationToken(user, null,
                AuthorityUtils.createAuthorityList(roles))).value();
    }

    static String bearer(String token) {
        return "Bearer " + token;
    }

    static MockMvc mockMvc(WebApplicationContext context) {
        return MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void noToken_isUnauthorizedWithJsonBody() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.path").value("/api/hello")));
    }

    @Test
    void validToken_isAuthenticated() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/hello").header("Authorization", bearer(token("alice", "ROLE_USER"))))
                .andExpect(status().isOk())
                .andExpect(result -> assertThat(result.getResponse().getContentAsString()).isEqualTo("alice")));
    }

    @Test
    void tokenSignedWithAnotherKey_isUnauthorized() {
        String forged = new AuthTokenProvider("another-secret-key-at-least-32-bytes!!!", null, Duration.ofMinutes(5))
                .generate(new UsernamePasswordAuthenticationToken("mallory", null, AuthorityUtils.NO_AUTHORITIES))
                .value();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(forged)))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void expiredToken_isUnauthorized() {
        String expired = Jwts.builder().subject("alice").claim("authorities", "")
                .expiration(Date.from(Instant.now().minusSeconds(60)))
                .signWith(Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8))).compact();
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(expired)))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void malformedToken_isUnauthorized() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer("garbage")))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void publicPath_needsNoToken() {
        runner.run(context -> mockMvc(context).perform(get("/public/hello"))
                .andExpect(status().isOk()));
    }

    @Test
    void publicPath_matchesOnlyItsPattern() {
        runner.run(context -> mockMvc(context).perform(get("/publicity"))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void post_withToken_needsNoCsrfToken() {
        runner.run(context -> mockMvc(context)
                .perform(post("/api/hello").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isOk()));
    }

    @Test
    void sessionFromEarlierRequest_doesNotAuthenticateWithoutToken() {
        runner.run(context -> {
            MockMvc mockMvc = mockMvc(context);
            MvcResult first = mockMvc.perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                    .andExpect(status().isOk()).andReturn();
            MockHttpSession session = (MockHttpSession) first.getRequest().getSession(false);
            mockMvc.perform(get("/api/hello").session(session != null ? session : new MockHttpSession()))
                    .andExpect(status().isUnauthorized());
        });
    }

    @Test
    void sessions_areNotCreated() {
        runner.run(context -> {
            MvcResult result = mockMvc(context)
                    .perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                    .andExpect(status().isOk()).andReturn();
            assertThat(result.getRequest().getSession(false)).isNull();
        });
    }

    @Test
    void generator_issuesTokenOnAuthPaths() {
        runner.run(context -> mockMvc(context)
                .perform(get("/auth/me").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isOk())
                .andExpect(header().exists("x-token-expiration")));
    }

    @Test
    void generator_doesNotIssueTokenOnOtherPaths() {
        runner.run(context -> mockMvc(context)
                .perform(get("/authors").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("x-token-expiration")));
    }

    @Test
    void generatorPaths_areConfigurable() {
        runner.withPropertyValues("jwt.security.generation.paths=/token")
                .run(context -> {
                    MockMvc mockMvc = mockMvc(context);
                    String bearer = bearer(token("alice"));
                    mockMvc.perform(get("/token").header("Authorization", bearer))
                            .andExpect(header().exists("x-token-expiration"));
                    mockMvc.perform(get("/auth/me").header("Authorization", bearer))
                            .andExpect(header().doesNotExist("x-token-expiration"));
                });
    }

    @Test
    void nonBearerAuthorizationHeader_isIgnored() {
        runner.run(context -> mockMvc(context)
                .perform(get("/public/hello").header("Authorization", "Basic YWxpY2U6cHdk"))
                .andExpect(status().isOk()));
    }

    @Test
    void token_isValidatedOnce() {
        AtomicInteger validations = new AtomicInteger();
        AuthTokenProvider counting = new AuthTokenProvider(SECRET, null, Duration.ofMinutes(5)) {
            @Override
            public Authentication validate(String token) {
                validations.incrementAndGet();
                return super.validate(token);
            }
        };
        runner.withBean("countingTokenProvider", AuthTokenProvider.class, () -> counting)
                .run(context -> {
                    mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                            .andExpect(status().isOk());
                    assertThat(validations).hasValue(1);
                });
    }

    @Test
    void corsDisabled_startsAndServesRequests() {
        runner.withPropertyValues("jwt.security.cors.enabled=false")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    mockMvc(context).perform(get("/public/hello")).andExpect(status().isOk());
                });
    }

    @Test
    void cors_unknownOriginIsNotAllowedByDefault() {
        runner.run(context -> mockMvc(context)
                .perform(options("/api/hello")
                        .header("Origin", "https://evil.example")
                        .header("Access-Control-Request-Method", "GET"))
                .andExpect(header().doesNotExist("Access-Control-Allow-Origin")));
    }

    @Test
    void cors_exposesGeneratedTokenHeaders() {
        runner.withPropertyValues("jwt.security.cors.allowed-origins=https://app.example")
                .run(context -> mockMvc(context)
                        .perform(get("/auth/me")
                                .header("Origin", "https://app.example")
                                .header("Authorization", bearer(token("alice"))))
                        .andExpect(status().isOk())
                        .andExpect(header().stringValues("Access-Control-Expose-Headers",
                                org.hamcrest.Matchers.hasItem(org.hamcrest.Matchers.containsString("x-token-expiration")))));
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnChain {
        @Bean
        SecurityFilterChain appSecurityFilterChain(HttpSecurity http) throws Exception {
            return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                    .httpBasic(withDefaults())
                    .build();
        }
    }

    @Test
    void appSecurityFilterChain_replacesJwtChain() {
        runner.withUserConfiguration(OwnChain.class)
                .run(context -> {
                    assertThat(context).hasNotFailed().doesNotHaveBean("jwtSecurityFilterChain");
                    mockMvc(context).perform(get("/api/hello")).andExpect(status().isOk());
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class BootApp {
    }

    /** Every auto-configuration from the imports files, ordered by Spring Boot, as in a real application. */
    @Test
    void fullAutoConfiguration_securesTheApplication() {
        new WebApplicationContextRunner()
                .withUserConfiguration(BootApp.class)
                .withPropertyValues(PROPERTIES)
                .run(context -> {
                    assertThat(context).hasNotFailed().hasBean("jwtSecurityFilterChain");
                    MockMvc mockMvc = mockMvc(context);
                    mockMvc.perform(get("/api/hello")).andExpect(status().isUnauthorized());
                    mockMvc.perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                            .andExpect(status().isOk());
                    mockMvc.perform(get("/public/hello")).andExpect(status().isOk());
                });
    }

    @Test
    void withoutEnableJwtSecurity_noJwtChain() {
        RUNNER.withUserConfiguration(Endpoints.class)
                .run(context -> assertThat(context).hasNotFailed()
                        .doesNotHaveBean("jwtSecurityFilterChain")
                        .doesNotHaveBean(JwtSecurityAutoConfiguration.class));
    }

    @Test
    void jwtDisabled_turnsOffTheJwtChain() {
        runner.withPropertyValues("jwt.enabled=false")
                .run(context -> assertThat(context).hasNotFailed()
                        .doesNotHaveBean("jwtSecurityFilterChain")
                        .doesNotHaveBean(AuthTokenProvider.class));
    }

    @Test
    void securityProperties_defaults() {
        runner.run(context -> {
            JwtSecurityProperties properties = context.getBean(JwtSecurityProperties.class);
            assertThat(properties.validation().headerName()).isEqualTo("Authorization");
            assertThat(properties.validation().tokenPrefix()).isEqualTo("Bearer ");
            assertThat(properties.generation().tokenPrefix()).isEqualTo("Bearer ");
            assertThat(properties.generation().expirationHeaderName()).isEqualTo("x-token-expiration");
            assertThat(properties.generation().paths()).containsExactly("/login", "/auth/**");
            assertThat(properties.cors().allowedOrigins()).isEmpty();
            assertThat(properties.cors().allowedMethods()).contains("GET", "OPTIONS");
            assertThat(properties.filter().order()).isEqualTo(JwtSecurityProperties.DEFAULT_FILTER_ORDER);
            assertThat(properties.exception().includeMessage()).isTrue();
            assertThat(properties.exception().includeStackTrace()).isFalse();
        });
    }

    @Test
    void negativeCorsMaxAge_failsAtStartupNamingTheProperty() {
        runner.withPropertyValues("jwt.security.cors.max-age=-1")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("jwt.security.cors.max-age must not be negative"));
    }

    @Test
    void jwtSecurityDisabled_leavesSpringBootDefaults() {
        runner.withPropertyValues("jwt.security.enabled=false")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean("jwtSecurityFilterChain"));
    }
}

package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;
import xyz.catuns.spring.jwt.core.apikey.ApiKey;
import xyz.catuns.spring.jwt.core.apikey.ApiKeyStore;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;
import xyz.catuns.spring.jwt.core.apikey.InMemoryApiKeyStore;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthentication;
import xyz.catuns.spring.jwt.security.configurer.JwtSecurityConfigurer;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.bearer;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.token;

class ApiKeySecurityTest {

    static final String PARTNER_KEY = "ak_partner-key-for-tests-only";

    private final WebApplicationContextRunner runner = JwtSecurityTest.RUNNER.withUserConfiguration(App.class)
            .withPropertyValues("jwt.security.api-keys.keys[0].name=partner",
                    "jwt.security.api-keys.keys[0].hash=" + ApiKeys.hash(PARTNER_KEY),
                    "jwt.security.api-keys.keys[0].scopes=orders.read");

    @Configuration(proxyBeanMethods = false)
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class App {
    }

    @RestController
    static class Endpoints {
        @GetMapping("/api/who")
        String who(Authentication authentication) {
            return authentication.getName() + " " + String.join(",", AuthorityUtils.authorityListToSet(
                    authentication.getAuthorities()).stream().filter(a -> a.startsWith("SCOPE_")).sorted().toList());
        }
    }

    @Test
    void validKey_isAuthenticatedWithItsScopes() {
        runner.run(context -> mockMvc(context).perform(get("/api/who").header("X-API-Key", PARTNER_KEY))
                .andExpect(status().isOk())
                .andExpect(content().string("partner SCOPE_orders.read")));
    }

    @Test
    void invalidKey_isUnauthorized_withoutSayingWhy() {
        runner.run(context -> mockMvc(context).perform(get("/api/who").header("X-API-Key", "ak_wrong"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentType("application/problem+json"))
                .andExpect(jsonPath("$.detail").value("The credentials are invalid"))
                .andExpect(content().string(not(containsString("ak_wrong")))));
    }

    @Test
    void noKey_isUnauthorized() {
        runner.run(context -> mockMvc(context).perform(get("/api/who")).andExpect(status().isUnauthorized()));
    }

    @Test
    void bearerToken_winsOverApiKey() {
        runner.run(context -> mockMvc(context).perform(get("/api/who")
                        .header("Authorization", bearer(token("alice"))).header("X-API-Key", PARTNER_KEY))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.startsWith("alice"))));
    }

    @Test
    void invalidBearerToken_isUnauthorized_evenWithAValidKey() {
        runner.run(context -> mockMvc(context).perform(get("/api/who")
                        .header("Authorization", bearer("not-a-token")).header("X-API-Key", PARTNER_KEY))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void headerName() {
        runner.withPropertyValues("jwt.security.api-keys.header-name=X-Partner-Key")
                .run(context -> {
                    mockMvc(context).perform(get("/api/who").header("X-Partner-Key", PARTNER_KEY)).andExpect(status().isOk());
                    mockMvc(context).perform(get("/api/who").header("X-API-Key", PARTNER_KEY))
                            .andExpect(status().isUnauthorized());
                });
    }

    @Test
    void disabled_keysAreIgnored() {
        runner.withPropertyValues("jwt.security.api-keys.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean(ApiKeyAuthentication.class);
                    mockMvc(context).perform(get("/api/who").header("X-API-Key", PARTNER_KEY))
                            .andExpect(status().isUnauthorized());
                });
    }

    @Test
    void noKeys_noApiKeyAuthentication() {
        JwtSecurityTest.RUNNER.withUserConfiguration(App.class)
                .run(context -> assertThat(context).doesNotHaveBean(ApiKeyStore.class)
                        .doesNotHaveBean(ApiKeyAuthentication.class));
    }

    @Test
    void theKeyItselfAsHash_failsStartupNamingTheEntry() {
        JwtSecurityTest.RUNNER.withUserConfiguration(App.class)
                .withPropertyValues("jwt.security.api-keys.keys[0].name=partner",
                        "jwt.security.api-keys.keys[0].hash=" + PARTNER_KEY)
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.security.api-keys.keys entry 'partner'")
                        .hasStackTraceContaining("not the key itself"));
    }

    @Test
    void entryWithoutHash_failsStartup() {
        JwtSecurityTest.RUNNER.withUserConfiguration(App.class)
                .withPropertyValues("jwt.security.api-keys.keys[0].name=partner")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.security.api-keys.keys entry 'partner'"));
    }

    @Configuration(proxyBeanMethods = false)
    static class Store {
        @Bean
        ApiKeyStore apiKeyStore() {
            return new InMemoryApiKeyStore(List.of(
                    new ApiKey(ApiKeys.hash("ak_job"), "nightly-job", Set.of("reports.write"), null),
                    new ApiKey(ApiKeys.hash("ak_old"), "retired", Set.of(), Instant.parse("2020-01-01T00:00:00Z"))));
        }
    }

    @Test
    void applicationStore_isUsed_expiredKeysFail() {
        JwtSecurityTest.RUNNER.withUserConfiguration(App.class, Store.class)
                .run(context -> {
                    mockMvc(context).perform(get("/api/who").header("X-API-Key", "ak_job"))
                            .andExpect(content().string("nightly-job SCOPE_reports.write"));
                    mockMvc(context).perform(get("/api/who").header("X-API-Key", "ak_old"))
                            .andExpect(status().isUnauthorized());
                });
    }

    @Configuration(proxyBeanMethods = false)
    @EnableJwtSecurity
    @Import(Endpoints.class)
    static class NoKeysChain {
        @Bean
        SecurityFilterChain chain(HttpSecurity http) {
            return http.with(JwtSecurityConfigurer.jwt().withoutApiKeys(), Customizer.withDefaults())
                    .authorizeHttpRequests(auth -> auth.anyRequest().authenticated()).build();
        }
    }

    @Test
    void ownChain_withoutApiKeys() {
        JwtSecurityTest.RUNNER.withUserConfiguration(NoKeysChain.class, Store.class)
                .run(context -> {
                    mockMvc(context).perform(get("/api/who").header("X-API-Key", "ak_job"))
                            .andExpect(status().isUnauthorized());
                    mockMvc(context).perform(get("/api/who").header("Authorization", bearer(token("alice"))))
                            .andExpect(status().isOk());
                });
    }
}

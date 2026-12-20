package xyz.catuns.spring.jwt.test;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;
import xyz.catuns.spring.jwt.core.trust.AuthoritiesPreset;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.test.JwtRequestPostProcessors.apiKey;
import static xyz.catuns.spring.jwt.test.JwtRequestPostProcessors.bearer;

@SpringBootTest(classes = TestApplication.class, properties = {
        "jwt.keys.secret=test-secret-key-at-least-32-bytes-long!!",
        "jwt.issuer=https://orders.internal",
        "jwt.security.api-keys.keys[0].name=partner",
        "jwt.security.api-keys.keys[0].hash=" + TestTokensTest.PARTNER_KEY_HASH,
        "jwt.security.api-keys.keys[0].scopes=orders.read"})
@Import(TestTokensTest.Keycloak.class)
class TestTokensTest {

    static final String PARTNER_KEY = "ak_partner";
    // ApiKeys.hash(PARTNER_KEY), as a constant for the annotation
    static final String PARTNER_KEY_HASH = "0d0217ac91c09c443206821ce4e26f1bde226abfd6e49af53fad30a2b9d079fc";

    static final TestIssuer KEYCLOAK = TestIssuer.create("https://keycloak.test/realms/shop");

    @TestConfiguration(proxyBeanMethods = false)
    static class Keycloak {
        @Bean
        TrustedIssuer keycloak() {
            return KEYCLOAK.trust().audiences(List.of("https://orders.internal"))
                    .authorities(AuthoritiesPreset.KEYCLOAK.converter()).build();
        }
    }

    @Autowired
    WebApplicationContext context;

    @Autowired
    TestTokens tokens;

    MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void userToken_passesTheFilterChain() throws Exception {
        mockMvc.perform(get("/api/who").with(bearer(tokens.user("alice", "ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andExpect(content().string("alice ROLE_ADMIN"));
    }

    @Test
    void expiredToken_isRejected() throws Exception {
        mockMvc.perform(get("/api/who").with(bearer(tokens.expired("alice"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenForAnotherService_isRejected() throws Exception {
        mockMvc.perform(get("/api/who").with(bearer(tokens.forAudience("https://billing.internal", "alice"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testIssuer_standsInForKeycloak() throws Exception {
        String token = KEYCLOAK.token("bob", "https://orders.internal", claims -> claims
                .claim("realm_access", Map.of("roles", List.of("admin")))
                .claim("scope", "orders.read"));
        mockMvc.perform(get("/api/who").with(bearer(token)))
                .andExpect(status().isOk())
                .andExpect(content().string("bob ROLE_admin,SCOPE_orders.read"));
    }

    @Test
    void testIssuer_untrustedIssuer_isRejected() throws Exception {
        String token = TestIssuer.create("https://stranger.test").token("eve", "https://orders.internal");
        mockMvc.perform(get("/api/who").with(bearer(token))).andExpect(status().isUnauthorized());
    }

    @Test
    void apiKey_inItsHeader() throws Exception {
        assertThat(ApiKeys.hash(PARTNER_KEY)).isEqualTo(PARTNER_KEY_HASH);
        mockMvc.perform(get("/api/who").with(apiKey(PARTNER_KEY)))
                .andExpect(content().string("partner SCOPE_orders.read"));
    }
}

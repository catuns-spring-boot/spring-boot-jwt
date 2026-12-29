package xyz.catuns.spring.jwt.test;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.test.JwtRequestPostProcessors.bearer;

/**
 * An application with the starter and Actuator: Boot's managementSecurityFilterChain (HTTP Basic,
 * every request) backs off, not the JWT chain. It is here and not in jwt-autoconfigure because
 * Boot's OAuth2 client module, on the test classpath there, happens to put the two in the right order.
 */
@SpringBootTest(classes = TestApplication.class, properties = {
        "jwt.keys.secret=test-secret-key-at-least-32-bytes-long!!",
        "jwt.issuer=https://orders.internal",
        "management.endpoints.web.exposure.include=health,info"})
class ActuatorTest {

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
    void theJwtChainIsTheOnlyOne() {
        assertThat(context.getBeansOfType(SecurityFilterChain.class)).containsOnlyKeys("jwtSecurityFilterChain");
    }

    @Test
    void noToken_bearerChallengeWithProblemDetails() throws Exception {
        mockMvc.perform(get("/api/who"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", startsWith("Bearer")))
                .andExpect(content().contentType("application/problem+json"));
    }

    @Test
    void validToken_isAccepted() throws Exception {
        mockMvc.perform(get("/api/who").with(bearer(tokens.user("alice", "ROLE_ADMIN"))))
                .andExpect(status().isOk());
    }

    @Test
    void healthIsPublic_otherEndpointsNeedAToken() throws Exception {
        mockMvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mockMvc.perform(get("/actuator/info")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/actuator/info").with(bearer(tokens.user("alice")))).andExpect(status().isOk());
    }
}

package xyz.catuns.spring.jwt.autoconfigure;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;
import xyz.catuns.spring.jwt.login.InMemoryRefreshTokenStore;
import xyz.catuns.spring.jwt.login.LoginService;
import xyz.catuns.spring.jwt.login.RefreshTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.JdbcRefreshTokenStore;
import xyz.catuns.spring.jwt.security.event.AuthenticationFailureReason;
import xyz.catuns.spring.jwt.security.event.JwtAuthenticationFailureEvent;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.bearer;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;

class LoginTest {

    @Configuration(proxyBeanMethods = false)
    static class Users {
        final List<JwtAuthenticationFailureEvent> failures = new CopyOnWriteArrayList<>();

        @Bean
        InMemoryUserDetailsManager users() {
            return new InMemoryUserDetailsManager(
                    User.withUsername("alice").password("{noop}wonderland").roles("USER").build(),
                    User.withUsername("bob").password("{noop}builder").roles("USER").disabled(true).build());
        }

        @Bean
        ApplicationListener<JwtAuthenticationFailureEvent> failures() {
            return failures::add;
        }
    }

    private final WebApplicationContextRunner runner = JwtSecurityTest.RUNNER
            .withConfiguration(AutoConfigurations.of(JwtLoginAutoConfiguration.class))
            .withUserConfiguration(JwtSecurityTest.App.class, Users.class);

    static String json(String... members) {
        StringBuilder json = new StringBuilder("{");
        for (int i = 0; i < members.length; i += 2) {
            json.append(i == 0 ? "" : ",").append('"').append(members[i]).append("\":\"").append(members[i + 1]).append('"');
        }
        return json.append('}').toString();
    }

    static MvcResult login(MockMvc mvc, String username, String password) throws Exception {
        return mvc.perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON)
                .content(json("username", username, "password", password))).andReturn();
    }

    static String member(MvcResult result, String member) throws Exception {
        return JsonPath.read(result.getResponse().getContentAsString(), "$." + member);
    }

    static MvcResult refresh(MockMvc mvc, String refreshToken) throws Exception {
        return mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                .content(json("refresh_token", refreshToken))).andReturn();
    }

    @Test
    void login_returnsTokens_theAccessTokenWorks() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON)
                            .content(json("username", "alice", "password", "wonderland")))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.token_type").value("Bearer"))
                    .andExpect(jsonPath("$.expires_in").value(3600))
                    .andExpect(jsonPath("$.refresh_token").isString());
            String access = member(login(mvc, "alice", "wonderland"), "access_token");
            mvc.perform(get("/api/hello").header("Authorization", bearer(access)))
                    .andExpect(status().isOk()).andExpect(content().string("alice"));
            assertThat(context.getBean(RefreshTokenStore.class)).isInstanceOf(InMemoryRefreshTokenStore.class);
        });
    }

    @Test
    void failedLogins_lookTheSame_eventsSayWhy() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            for (String[] attempt : new String[][]{{"alice", "wrong"}, {"nobody", "x"}, {"bob", "builder"}}) {
                MvcResult result = login(mvc, attempt[0], attempt[1]);
                assertThat(result.getResponse().getStatus()).isEqualTo(401);
                assertThat(member(result, "detail")).isEqualTo("The credentials are invalid");
                assertThat(result.getResponse().getContentAsString()).doesNotContain(attempt[0]);
            }
            assertThat(context.getBean(Users.class).failures).extracting(JwtAuthenticationFailureEvent::getReason)
                    .containsExactly(AuthenticationFailureReason.INVALID_CREDENTIALS,
                            AuthenticationFailureReason.INVALID_CREDENTIALS,
                            AuthenticationFailureReason.ACCOUNT_UNAVAILABLE);
        });
    }

    @Test
    void refresh_rotates_reuseRevokesTheLogin() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            String first = member(login(mvc, "alice", "wonderland"), "refresh_token");
            MvcResult refreshed = refresh(mvc, first);
            assertThat(refreshed.getResponse().getStatus()).isEqualTo(200);
            String second = member(refreshed, "refresh_token");
            assertThat(second).isNotEqualTo(first);
            mvc.perform(get("/api/hello").header("Authorization", bearer(member(refreshed, "access_token"))))
                    .andExpect(status().isOk());

            assertThat(refresh(mvc, first).getResponse().getStatus()).as("reused").isEqualTo(401);
            assertThat(refresh(mvc, second).getResponse().getStatus()).as("family revoked").isEqualTo(401);
            assertThat(context.getBean(Users.class).failures).extracting(JwtAuthenticationFailureEvent::getReason)
                    .containsExactly(AuthenticationFailureReason.REFRESH_TOKEN_REUSED,
                            AuthenticationFailureReason.INVALID_REFRESH_TOKEN);
        });
    }

    @Test
    void refresh_afterTheAccountIsDisabled_fails() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            String refreshToken = member(login(mvc, "alice", "wonderland"), "refresh_token");
            context.getBean(InMemoryUserDetailsManager.class).updateUser(
                    User.withUsername("alice").password("{noop}wonderland").roles("USER").accountLocked(true).build());
            assertThat(refresh(mvc, refreshToken).getResponse().getStatus()).isEqualTo(401);
            assertThat(context.getBean(Users.class).failures).extracting(JwtAuthenticationFailureEvent::getReason)
                    .containsExactly(AuthenticationFailureReason.ACCOUNT_UNAVAILABLE);
        });
    }

    @Test
    void refresh_picksUpChangedAuthorities() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            String refreshToken = member(login(mvc, "alice", "wonderland"), "refresh_token");
            context.getBean(InMemoryUserDetailsManager.class).updateUser(
                    User.withUsername("alice").password("{noop}wonderland").roles("USER", "ADMIN").build());
            String access = member(refresh(mvc, refreshToken), "access_token");
            assertThat(context.getBean(TrustedIssuers.class)
                    .find(JwtSecurityTest.ORDERS).orElseThrow().decoder().decode(access)
                    .getClaimAsStringList("authorities")).contains("ROLE_ADMIN");
        });
    }

    @Test
    void logout_revokesTheAccessAndRefreshTokens() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            MvcResult tokens = login(mvc, "alice", "wonderland");
            String access = member(tokens, "access_token");
            String refreshToken = member(tokens, "refresh_token");

            mvc.perform(post("/auth/logout").header("Authorization", bearer(access))
                            .contentType(MediaType.APPLICATION_JSON).content(json("refresh_token", refreshToken)))
                    .andExpect(status().isNoContent());
            mvc.perform(get("/api/hello").header("Authorization", bearer(access))).andExpect(status().isUnauthorized());
            assertThat(refresh(mvc, refreshToken).getResponse().getStatus()).isEqualTo(401);
            // Twice, or with nothing: still 204
            mvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isNoContent());
        });
    }

    @Test
    void badRequests() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON).content("not json"))
                    .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("invalid_request"));
            mvc.perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON).content(json("username", "alice")))
                    .andExpect(status().isBadRequest());
            mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content("[]"))
                    .andExpect(status().isBadRequest());
            mvc.perform(get("/auth/token")).andExpect(status().isMethodNotAllowed())
                    .andExpect(header().string("Allow", "POST"));
        });
    }

    @Test
    void path() {
        runner.withPropertyValues("jwt.login.path=/api/session").run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(post("/api/session/token").contentType(MediaType.APPLICATION_JSON)
                    .content(json("username", "alice", "password", "wonderland"))).andExpect(status().isOk());
            mvc.perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON)
                            .content(json("username", "alice", "password", "wonderland")))
                    .andExpect(status().isUnauthorized());
        });
    }

    @Test
    void jdbcStore_withADataSource() {
        runner.withConfiguration(AutoConfigurations.of(DataSourceAutoConfiguration.class))
                .withPropertyValues("spring.datasource.url=jdbc:h2:mem:login;DB_CLOSE_DELAY=-1",
                        "jwt.login.jdbc.initialize-schema=true")
                .run(context -> {
                    assertThat(context.getBean(RefreshTokenStore.class)).isInstanceOf(JdbcRefreshTokenStore.class);
                    MockMvc mvc = mockMvc(context);
                    MvcResult tokens = login(mvc, "alice", "wonderland");
                    String second = member(refresh(mvc, member(tokens, "refresh_token")), "refresh_token");
                    assertThat(refresh(mvc, member(tokens, "refresh_token")).getResponse().getStatus()).isEqualTo(401);
                    assertThat(refresh(mvc, second).getResponse().getStatus()).isEqualTo(401);

                    String access = member(login(mvc, "alice", "wonderland"), "access_token");
                    mvc.perform(post("/auth/logout").header("Authorization", bearer(access))
                            .contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isNoContent());
                    mvc.perform(get("/api/hello").header("Authorization", bearer(access)))
                            .andExpect(status().isUnauthorized());
                });
    }

    @Test
    void fullAutoConfiguration_servesTheEndpoints() {
        // H2 is on the test classpath: the JDBC store, with the tables created
        new WebApplicationContextRunner().withPropertyValues(JwtSecurityTest.PROPERTIES)
                .withPropertyValues("jwt.login.jdbc.initialize-schema=true")
                .withUserConfiguration(JwtSecurityTest.FullApp.class, Users.class)
                .run(context -> {
                    assertThat(context).hasNotFailed().hasSingleBean(LoginService.class);
                    MockMvc mvc = mockMvc(context);
                    String access = member(login(mvc, "alice", "wonderland"), "access_token");
                    mvc.perform(get("/api/hello").header("Authorization", bearer(access))).andExpect(status().isOk());
                });
    }

    @Test
    void jdbcStore_missingTables_failStartup() {
        runner.withConfiguration(AutoConfigurations.of(DataSourceAutoConfiguration.class))
                .withPropertyValues("spring.datasource.url=jdbc:h2:mem:empty;DB_CLOSE_DELAY=-1")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("jwt-login's table jwt_refresh_token is missing")
                        .hasStackTraceContaining("jwt.login.jdbc.initialize-schema=true"));
    }

    @Test
    void storeJdbc_withoutDataSource_failsAtStartup() {
        runner.withPropertyValues("jwt.login.store=jdbc").run(context -> assertThat(context).getFailure()
                .hasStackTraceContaining("jwt.login.store=jdbc needs spring-jdbc and a DataSource"));
    }

    @Test
    void noUserDetailsService_failsAtStartup() {
        JwtSecurityTest.RUNNER.withConfiguration(AutoConfigurations.of(JwtLoginAutoConfiguration.class))
                .withUserConfiguration(JwtSecurityTest.App.class)
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("jwt-login needs a UserDetailsService bean"));
    }

    @Test
    void noKeys_noLogin() {
        new WebApplicationContextRunner().withConfiguration(JwtSecurityTest.RUNNER_CONFIGURATIONS)
                .withConfiguration(AutoConfigurations.of(JwtLoginAutoConfiguration.class))
                .withUserConfiguration(JwtSecurityTest.App.class, Users.class)
                .withPropertyValues("jwt.trust.issuers[0].issuer=https://idp.example",
                        "jwt.trust.issuers[0].issuer-uri=https://idp.example")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(LoginService.class));
    }

    @Test
    void disabled() {
        runner.withPropertyValues("jwt.login.enabled=false").run(context -> mockMvc(context)
                .perform(post("/auth/token").contentType(MediaType.APPLICATION_JSON)
                        .content(json("username", "alice", "password", "wonderland")))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(not(containsString("access_token")))));
    }
}

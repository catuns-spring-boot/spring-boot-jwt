package xyz.catuns.spring.jwt.autoconfigure;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.audit.AuditEvent;
import org.springframework.boot.actuate.audit.InMemoryAuditEventRepository;
import org.springframework.boot.actuate.audit.listener.AuditListener;
import org.springframework.boot.actuate.security.AuthenticationAuditListener;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.test.web.servlet.MockMvc;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;
import xyz.catuns.spring.jwt.security.event.AuthenticationFailureReason;
import xyz.catuns.spring.jwt.security.event.AuthenticationMetrics;
import xyz.catuns.spring.jwt.security.event.JwtAuthenticationFailureEvent;
import xyz.catuns.spring.jwt.security.event.JwtAuthenticationSuccessEvent;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.ORDERS;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.bearer;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.token;

class AuthenticationEventsTest {

    static final String OTHER_SECRET = "another-secret-key-at-least-32-bytes!!";

    @Configuration(proxyBeanMethods = false)
    static class Observability {
        final List<AbstractAuthenticationEvent> events = new CopyOnWriteArrayList<>();

        @Bean
        MeterRegistry meterRegistry() {
            return new SimpleMeterRegistry();
        }

        @Bean
        ApplicationListener<AbstractAuthenticationEvent> recorder() {
            return events::add;
        }

        @Bean
        InMemoryAuditEventRepository auditEventRepository() {
            return new InMemoryAuditEventRepository();
        }

        @Bean
        AuditListener auditListener(InMemoryAuditEventRepository repository) {
            return new AuditListener(repository);
        }

        @Bean
        AuthenticationAuditListener authenticationAuditListener() {
            return new AuthenticationAuditListener();
        }
    }

    private final WebApplicationContextRunner runner = JwtSecurityTest.RUNNER
            .withUserConfiguration(JwtSecurityTest.App.class, Observability.class)
            .withPropertyValues("jwt.security.api-keys.keys[0].name=partner",
                    "jwt.security.api-keys.keys[0].hash=" + ApiKeys.hash("ak_partner"));

    private static AuthenticationFailureReason reasonOf(MockMvc mvc, Observability observability, String token)
            throws Exception {
        observability.events.clear();
        mvc.perform(get("/api/hello").header("Authorization", bearer(token))).andExpect(status().isUnauthorized());
        assertThat(observability.events).hasSize(1).first().isInstanceOf(JwtAuthenticationFailureEvent.class);
        return ((JwtAuthenticationFailureEvent) observability.events.getFirst()).getReason();
    }

    @Test
    void success_hasTheIssuer() {
        runner.run(context -> {
            Observability observability = context.getBean(Observability.class);
            mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                    .andExpect(status().isOk());
            assertThat(observability.events).hasSize(1);
            JwtAuthenticationSuccessEvent event = (JwtAuthenticationSuccessEvent) observability.events.getFirst();
            assertThat(event.getMethod()).isEqualTo("bearer");
            assertThat(event.getIssuer()).isEqualTo(ORDERS);
            assertThat(event.getAuthentication().getName()).isEqualTo("alice");
        });
    }

    /** An issuer that is a name, not a URL, such as spring.application.name: iss is a StringOrURI. */
    @Test
    void success_withAPlainNameIssuer() {
        runner.withPropertyValues("jwt.issuer=orders").run(context -> {
            Observability observability = context.getBean(Observability.class);
            String token = new TokenIssuer(JwtKeys.secret(Keys.SECRET, null), "orders", Duration.ofMinutes(5))
                    .issue(TokenRequest.of("alice", List.of())).value();
            mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token)))
                    .andExpect(status().isOk());
            assertThat(((JwtAuthenticationSuccessEvent) observability.events.getFirst()).getIssuer()).isEqualTo("orders");
        });
    }

    @Test
    void failures_haveTheirReason() {
        runner.withPropertyValues("jwt.trust.issuers[0].issuer=https://billing.internal",
                        "jwt.trust.issuers[0].secret=" + OTHER_SECRET)
                .run(context -> {
                    MockMvc mvc = mockMvc(context);
                    Observability observability = context.getBean(Observability.class);
                    TokenIssuer own = JwtSecurityTest.ownIssuer();
                    Instant past = Instant.now().minus(Duration.ofHours(2));

                    assertThat(reasonOf(mvc, observability, own.issue(TokenRequest.of("alice", List.of()),
                            c -> c.issuedAt(past).expiresAt(past.plusSeconds(60))).value()))
                            .isEqualTo(AuthenticationFailureReason.EXPIRED);
                    assertThat(reasonOf(mvc, observability, own.issue(TokenRequest.of("alice", List.of())
                            .withAudiences(List.of("https://billing.internal"))).value()))
                            .isEqualTo(AuthenticationFailureReason.INVALID_AUDIENCE);
                    assertThat(reasonOf(mvc, observability, new TokenIssuer(JwtKeys.secret(Keys.SECRET, null),
                            "https://stranger.internal", Duration.ofMinutes(5)).issue(TokenRequest.of("eve", List.of())
                            .withAudiences(List.of(ORDERS))).value()))
                            .isEqualTo(AuthenticationFailureReason.UNTRUSTED_ISSUER);
                    assertThat(reasonOf(mvc, observability, new TokenIssuer(JwtKeys.secret(OTHER_SECRET, null), ORDERS,
                            Duration.ofMinutes(5)).issue(TokenRequest.of("eve", List.of())).value()))
                            .isEqualTo(AuthenticationFailureReason.INVALID_SIGNATURE);
                    assertThat(reasonOf(mvc, observability, "not-a-token"))
                            .isEqualTo(AuthenticationFailureReason.MALFORMED);
                });
    }

    @Test
    void apiKeys() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            Observability observability = context.getBean(Observability.class);
            mvc.perform(get("/api/hello").header("X-API-Key", "ak_partner")).andExpect(status().isOk());
            mvc.perform(get("/api/hello").header("X-API-Key", "ak_wrong")).andExpect(status().isUnauthorized());
            assertThat(observability.events).hasSize(2);
            assertThat(((JwtAuthenticationSuccessEvent) observability.events.get(0)).getMethod()).isEqualTo("api-key");
            JwtAuthenticationFailureEvent failure = (JwtAuthenticationFailureEvent) observability.events.get(1);
            assertThat(failure.getMethod()).isEqualTo("api-key");
            assertThat(failure.getReason()).isEqualTo(AuthenticationFailureReason.INVALID_API_KEY);
        });
    }

    @Test
    void noCredentials_noEvent() {
        runner.run(context -> {
            mockMvc(context).perform(get("/api/hello")).andExpect(status().isUnauthorized());
            mockMvc(context).perform(get("/public/hello")).andExpect(status().isOk());
            assertThat(context.getBean(Observability.class).events).isEmpty();
        });
    }

    @Test
    void metrics_boundedTags() {
        runner.run(context -> {
            MockMvc mvc = mockMvc(context);
            mvc.perform(get("/api/hello").header("Authorization", bearer(token("alice"))));
            mvc.perform(get("/api/hello").header("Authorization", bearer(token("bob"))));
            mvc.perform(get("/api/hello").header("Authorization", bearer("not-a-token")));
            mvc.perform(get("/api/hello").header("X-API-Key", "ak_wrong"));
            MeterRegistry registry = context.getBean(MeterRegistry.class);

            assertThat(registry.get(AuthenticationMetrics.METER_NAME).tags("method", "bearer", "result", "success",
                    "issuer", ORDERS, "reason", "none").counter().count()).isEqualTo(2);
            assertThat(registry.get(AuthenticationMetrics.METER_NAME).tags("method", "bearer", "result", "failure",
                    "issuer", "none", "reason", "malformed").counter().count()).isEqualTo(1);
            assertThat(registry.get(AuthenticationMetrics.METER_NAME).tags("method", "api-key", "result", "failure",
                    "reason", "invalid-api-key").counter().count()).isEqualTo(1);
            assertThat(registry.get(AuthenticationMetrics.METER_NAME).counters()).hasSize(3);
        });
    }

    @Test
    void auditEvents_neverRecordTheRejectedToken() {
        runner.run(context -> {
            String rejected = JwtSecurityTest.ownIssuer().issue(TokenRequest.of("alice", List.of())
                    .withAudiences(List.of("https://billing.internal"))).value();
            mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token("alice"))));
            mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(rejected)));

            List<AuditEvent> audit = context.getBean(InMemoryAuditEventRepository.class).find(null, null, null);
            assertThat(audit).extracting(AuditEvent::getType)
                    .containsExactlyInAnyOrder("AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE");
            AuditEvent failure = audit.stream().filter(e -> e.getType().equals("AUTHENTICATION_FAILURE")).findFirst()
                    .orElseThrow();
            assertThat(failure.getPrincipal()).isEqualTo("unknown");
            assertThat(failure.toString()).doesNotContain(rejected);
        });
    }

    @Test
    void noMeterRegistry_noMetrics() {
        JwtSecurityTest.RUNNER.withUserConfiguration(JwtSecurityTest.App.class)
                .run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer(token("alice"))))
                        .andExpect(status().isOk()));
    }
}

package xyz.catuns.spring.jwt.autoconfigure;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.client.autoconfigure.HttpClientAutoConfiguration;
import org.springframework.boot.http.client.autoconfigure.service.HttpServiceClientPropertiesAutoConfiguration;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.service.HttpServiceClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.service.annotation.GetExchange;
import org.springframework.web.service.registry.ImportHttpServices;
import xyz.catuns.spring.jwt.client.JwtClients;
import xyz.catuns.spring.jwt.core.key.JwtKeys;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

class JwtClientAutoConfigurationTest {

    static final String ORDERS = "https://orders.internal";
    static final String BILLING = "https://billing.internal";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JacksonAutoConfiguration.class,
                    HttpMessageConvertersAutoConfiguration.class, RestClientAutoConfiguration.class,
                    HttpServiceClientAutoConfiguration.class, HttpServiceClientPropertiesAutoConfiguration.class,
                    HttpClientAutoConfiguration.class, OAuth2ClientAutoConfiguration.class,
                    JwtAutoConfiguration.class, JwtClientAutoConfiguration.class));

    /** Records the Authorization header of each request; /token answers as an identity provider. */
    private HttpServer server;
    private final List<String> authorizations = new CopyOnWriteArrayList<>();
    private final List<String> tokenRequests = new CopyOnWriteArrayList<>();

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/token", exchange -> {
            try (InputStream body = exchange.getRequestBody()) {
                tokenRequests.add(new String(body.readAllBytes(), StandardCharsets.UTF_8));
            }
            byte[] json = "{\"access_token\":\"idp-token\",\"token_type\":\"Bearer\",\"expires_in\":300}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, json.length);
            exchange.getResponseBody().write(json);
            exchange.close();
        });
        server.createContext("/", exchange -> {
            authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] ok = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    private String url() {
        return "http://localhost:" + server.getAddress().getPort();
    }

    private static String call(JwtClients clients, String name) {
        return clients.restClient(name).get().uri("/invoices").retrieve().body(String.class);
    }

    private Jwt decodeRecorded(int index) {
        String token = authorizations.get(index).substring("Bearer ".length());
        return JwtKeys.secret(Keys.SECRET, null).decoder().decode(token);
    }

    @Test
    void serviceToken_isSentWithTheCalledServicesAudience() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.client.registrations.billing.audience=" + BILLING,
                        "jwt.client.registrations.billing.scopes=invoices.read",
                        "jwt.client.registrations.billing.base-url=" + url())
                .run(context -> {
                    JwtClients clients = context.getBean(JwtClients.class);
                    assertThat(call(clients, "billing")).isEqualTo("ok");
                    call(clients, "billing");

                    Jwt jwt = decodeRecorded(0);
                    assertThat(jwt.getIssuer().toString()).isEqualTo(ORDERS);
                    assertThat(jwt.getAudience()).containsExactly(BILLING);
                    assertThat(jwt.getClaimAsString("scope")).isEqualTo("invoices.read");
                    assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
                    assertThat(authorizations.get(1)).as("cached").isEqualTo(authorizations.get(0));
                });
    }

    @Test
    void serviceToken_expiration() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.client.registrations.billing.audience=" + BILLING,
                        "jwt.client.registrations.billing.expiration=30s",
                        "jwt.client.registrations.billing.base-url=" + url())
                .run(context -> {
                    call(context.getBean(JwtClients.class), "billing");
                    Jwt jwt = decodeRecorded(0);
                    assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofSeconds(30));
                });
    }

    @Test
    void serviceToken_withoutKeys_failsAtStartup() {
        runner.withPropertyValues("jwt.client.registrations.billing.audience=" + BILLING)
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
                        "Invalid jwt.client.registrations.billing: a service-token is signed by this service: "
                                + "set jwt.keys and jwt.issuer"));
    }

    @Test
    void serviceToken_withoutAudience_failsAtStartup() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.client.registrations.billing.base-url=" + url())
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
                        "Invalid jwt.client.registrations.billing: A service token needs the audience"));
    }

    @Test
    void clientCredentials_tokenFromTheIdentityProvider() {
        runner.withPropertyValues(
                        "spring.security.oauth2.client.registration.billing.client-id=orders",
                        "spring.security.oauth2.client.registration.billing.client-secret=s3cret",
                        "spring.security.oauth2.client.registration.billing.authorization-grant-type=client_credentials",
                        "spring.security.oauth2.client.registration.billing.scope=invoices.read",
                        "spring.security.oauth2.client.registration.billing.provider=idp",
                        "spring.security.oauth2.client.provider.idp.token-uri=" + url() + "/token",
                        "jwt.client.registrations.billing.type=client-credentials",
                        "jwt.client.registrations.billing.base-url=" + url())
                .run(context -> {
                    JwtClients clients = context.getBean(JwtClients.class);
                    call(clients, "billing");
                    call(clients, "billing");
                    assertThat(authorizations).containsExactly("Bearer idp-token", "Bearer idp-token");
                    assertThat(tokenRequests).as("one token request, then cached").hasSize(1);
                    assertThat(tokenRequests.getFirst()).contains("grant_type=client_credentials")
                            .contains("scope=invoices.read");
                });
    }

    @Test
    void clientCredentials_withoutRegistration_failsAtStartup() {
        runner.withPropertyValues("jwt.client.registrations.billing.type=client-credentials")
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
                        "client-credentials needs spring-boot-starter-security-oauth2-client"));
    }

    @Test
    void clientCredentials_otherGrantType_failsAtStartup() {
        runner.withPropertyValues(
                        "spring.security.oauth2.client.registration.billing.client-id=orders",
                        "spring.security.oauth2.client.registration.billing.authorization-grant-type=authorization_code",
                        "spring.security.oauth2.client.registration.billing.redirect-uri=http://localhost/callback",
                        "spring.security.oauth2.client.registration.billing.provider=idp",
                        "spring.security.oauth2.client.provider.idp.authorization-uri=" + url() + "/authorize",
                        "spring.security.oauth2.client.provider.idp.token-uri=" + url() + "/token",
                        "jwt.client.registrations.billing.type=client-credentials")
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
                        "must use authorization-grant-type client_credentials"));
    }

    @Test
    void clientCredentials_withAudience_failsAtStartup() {
        runner.withPropertyValues("jwt.client.registrations.billing.type=client-credentials",
                        "jwt.client.registrations.billing.audience=" + BILLING)
                .run(context -> assertThat(context).getFailure().hasStackTraceContaining(
                        "audience and scopes are only read by type service-token"));
    }

    @Test
    void apiKey_isSentInItsHeader() {
        runner.withPropertyValues("jwt.client.registrations.partner.type=api-key",
                        "jwt.client.registrations.partner.api-key=ak_secret",
                        "jwt.client.registrations.partner.header-name=Authorization",
                        "jwt.client.registrations.partner.base-url=" + url())
                .run(context -> {
                    call(context.getBean(JwtClients.class), "partner");
                    assertThat(authorizations).containsExactly("ak_secret");
                });
    }

    @Test
    void apiKey_missing_failsAtStartup() {
        runner.withPropertyValues("jwt.client.registrations.partner.type=api-key")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("Invalid jwt.client.registrations.partner: api-key is required"));
    }

    @Test
    void apiKey_onAServiceToken_failsAtStartup() {
        runner.withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.client.registrations.billing.audience=" + BILLING,
                        "jwt.client.registrations.billing.api-key=ak_secret")
                .run(context -> assertThat(context).getFailure()
                        .hasStackTraceContaining("api-key is only read by type api-key")
                        .hasStackTraceContaining("Invalid jwt.client.registrations.billing"));
    }

    @Test
    void noRegistrations_emptyClients() {
        runner.run(context -> assertThat(context.getBean(JwtClients.class).names()).isEmpty());
    }

    @Test
    void disabled_noClients() {
        runner.withPropertyValues("jwt.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(JwtClients.class));
    }

    interface BillingApi {
        @GetExchange("/invoices")
        String invoices();
    }

    @Configuration(proxyBeanMethods = false)
    @ImportHttpServices(group = "billing", types = BillingApi.class)
    static class HttpServices {
    }

    @Test
    void httpServiceGroup_ofTheSameName_getsTheServiceToken() {
        runner.withUserConfiguration(HttpServices.class)
                .withPropertyValues("jwt.keys.secret=" + Keys.SECRET, "jwt.issuer=" + ORDERS,
                        "jwt.client.registrations.billing.audience=" + BILLING,
                        "spring.http.serviceclient.billing.base-url=" + url())
                .run(context -> {
                    assertThat(context.getBean(BillingApi.class).invoices()).isEqualTo("ok");
                    assertThat(decodeRecorded(0).getAudience()).containsExactly(BILLING);
                });
    }
}

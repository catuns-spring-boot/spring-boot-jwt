package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;
import xyz.catuns.spring.jwt.client.JwtClients;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.core.token.TokenRequest;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Two real services on random ports: billing signs a token for orders with its private key, and
 * orders verifies it with the public keys billing serves at /.well-known/jwks.json.
 */
class ServiceToServiceTest {

    static final String BILLING = "https://billing.internal";
    static final String ORDERS = "https://orders.internal";

    @TempDir
    Path dir;

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableJwtSecurity
    @Import(Hello.class)
    static class Service {
    }

    @RestController
    static class Hello {
        @GetMapping("/api/caller")
        String caller(Authentication authentication) {
            return authentication.getName();
        }

        @GetMapping("/api/authorities")
        String authorities(Authentication authentication) {
            return String.join(" ", AuthorityUtils.authorityListToSet(authentication.getAuthorities()));
        }
    }

    private static ConfigurableApplicationContext start(String... properties) {
        SpringApplication application = new SpringApplication(Service.class);
        // jwt-login is on the test classpath, and these services have no users
        String[] args = new String[properties.length + 2];
        args[0] = "--server.port=0";
        args[1] = "--jwt.login.enabled=false";
        for (int i = 0; i < properties.length; i++) {
            args[i + 2] = "--" + properties[i];
        }
        return application.run(args);
    }

    private static int port(ConfigurableApplicationContext context) {
        return ((WebServerApplicationContext) context).getWebServer().getPort();
    }

    @Test
    void ordersAcceptsBillingsToken_throughBillingsJwkSet() {
        String billingKey = Keys.privateKeyFile(dir, "billing.pem", Keys.rsa());
        try (ConfigurableApplicationContext billing = start("jwt.issuer=" + BILLING, "jwt.keys.private-key=" + billingKey)) {
            String jwks = "http://localhost:" + port(billing) + "/.well-known/jwks.json";
            try (ConfigurableApplicationContext orders = start("jwt.issuer=" + ORDERS,
                    "jwt.trust.issuers[0].issuer=" + BILLING, "jwt.trust.issuers[0].jwk-set-uri=" + jwks)) {
                TokenIssuer billingTokens = billing.getBean(TokenIssuer.class);
                RestClient client = RestClient.create("http://localhost:" + port(orders));

                String forOrders = billingTokens.issue(TokenRequest.of("billing", List.of())
                        .withAudiences(List.of(ORDERS))).value();
                assertThat(client.get().uri("/api/caller").header("Authorization", "Bearer " + forOrders)
                        .retrieve().body(String.class)).isEqualTo("billing");

                // Billing's token for itself must not work at orders
                String forBilling = billingTokens.issue(TokenRequest.of("billing", List.of())).value();
                assertThat(status(client, forBilling).value()).isEqualTo(401);
            }
        }
    }

    @Test
    void billingCallsOrders_withAServiceToken() {
        String billingKey = Keys.privateKeyFile(dir, "billing.pem", Keys.rsa());
        try (ConfigurableApplicationContext billing = start("jwt.issuer=" + BILLING, "jwt.keys.private-key=" + billingKey,
                "jwt.client.registrations.orders.audience=" + ORDERS,
                "jwt.client.registrations.orders.scopes=orders.read")) {
            String jwks = "http://localhost:" + port(billing) + "/.well-known/jwks.json";
            try (ConfigurableApplicationContext orders = start("jwt.issuer=" + ORDERS,
                    "jwt.trust.issuers[0].issuer=" + BILLING, "jwt.trust.issuers[0].jwk-set-uri=" + jwks)) {
                RestClient client = billing.getBean(JwtClients.class).builder("orders")
                        .baseUrl("http://localhost:" + port(orders)).build();

                assertThat(client.get().uri("/api/caller").retrieve().body(String.class)).isEqualTo(BILLING);
                assertThat(client.get().uri("/api/authorities").retrieve().body(String.class).split(" "))
                        .contains("SCOPE_orders.read");
            }
        }
    }

    private static HttpStatusCode status(RestClient client, String token) {
        ResponseEntity<Void> response = client.get().uri("/api/caller").header("Authorization", "Bearer " + token)
                .retrieve().onStatus(s -> true, (request, resp) -> { }).toBodilessEntity();
        return response.getStatusCode();
    }
}

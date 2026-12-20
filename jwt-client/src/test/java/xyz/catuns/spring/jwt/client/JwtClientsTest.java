package xyz.catuns.spring.jwt.client;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class JwtClientsTest {

    private final ServiceTokenProvider tokens = new ServiceTokenProvider(
            new TokenIssuer(JwtKeys.secret(ServiceTokenProviderTest.SECRET, null), ServiceTokenProviderTest.ORDERS,
                    Duration.ofHours(1)),
            ServiceTokenProviderTest.BILLING, List.of("invoices.read"));

    @Test
    void builder_setsBaseUrlAndBearerToken() {
        RestClient.Builder base = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(base).build();
        JwtClients clients = new JwtClients(
                Map.of("billing", new JwtClients.Client(new ServiceTokenInterceptor(tokens), "https://billing.example")),
                () -> base);

        String token = tokens.token().value();
        server.expect(requestTo("https://billing.example/invoices/1"))
                .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));
        clients.restClient("billing").get().uri("/invoices/1").retrieve().toBodilessEntity();
        server.verify();
    }

    @Test
    void existingAuthorizationHeader_isKept() {
        RestClient.Builder base = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(base).build();
        JwtClients clients = new JwtClients(Map.of("billing", new JwtClients.Client(new ServiceTokenInterceptor(tokens), null)),
                () -> base);
        server.expect(requestTo("https://elsewhere.example/x"))
                .andExpect(header(HttpHeaders.AUTHORIZATION, "Basic abc"))
                .andRespond(withSuccess());
        clients.restClient("billing").get().uri("https://elsewhere.example/x").header(HttpHeaders.AUTHORIZATION, "Basic abc")
                .retrieve().toBodilessEntity();
        server.verify();
    }

    @Test
    void unknownClient_namesTheProperty() {
        JwtClients clients = new JwtClients(Map.of("billing", new JwtClients.Client(new ServiceTokenInterceptor(tokens), null)),
                RestClient::builder);
        assertThat(clients.names()).containsExactly("billing");
        assertThatThrownBy(() -> clients.restClient("shipping"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("No client 'shipping': set jwt.client.registrations.shipping (clients: billing)");
    }
}

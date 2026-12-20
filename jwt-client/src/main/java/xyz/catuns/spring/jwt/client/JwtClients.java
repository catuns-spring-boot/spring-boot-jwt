package xyz.catuns.spring.jwt.client;

import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.web.client.RestClient;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The outgoing clients of this service, by name: each one authenticates its requests to one other
 * service, with a service token or a client credentials token.
 * <pre>{@code
 * RestClient billing = clients.restClient("billing");
 * Invoice invoice = billing.get().uri("/invoices/{id}", id).retrieve().body(Invoice.class);
 * }</pre>
 * An HTTP service group with the same name gets the same authentication.
 */
public final class JwtClients {

    /**
     * One outgoing client.
     *
     * @param interceptor authenticates each request
     * @param baseUrl     the called service's base URL, or {@code null}
     */
    public record Client(ClientHttpRequestInterceptor interceptor, String baseUrl) {

        public Client {
            if (interceptor == null) {
                throw new IllegalArgumentException("A client needs an interceptor");
            }
        }
    }

    private final Map<String, Client> clients;
    private final Supplier<RestClient.Builder> builders;

    /**
     * @param clients  the clients by name
     * @param builders a new {@link RestClient.Builder} on each call, such as Spring Boot's
     */
    public JwtClients(Map<String, Client> clients, Supplier<RestClient.Builder> builders) {
        this.clients = Collections.unmodifiableMap(new LinkedHashMap<>(clients));
        this.builders = builders == null ? RestClient::builder : builders;
    }

    /** A new builder for the named client: its base URL, if any, and its authentication. */
    public RestClient.Builder builder(String name) {
        Client client = client(name);
        RestClient.Builder builder = builders.get().requestInterceptor(client.interceptor());
        if (client.baseUrl() != null) {
            builder.baseUrl(client.baseUrl());
        }
        return builder;
    }

    /** A new client for the named service. */
    public RestClient restClient(String name) {
        return builder(name).build();
    }

    /** The interceptor of the named client, for a client built another way. */
    public ClientHttpRequestInterceptor interceptor(String name) {
        return client(name).interceptor();
    }

    /** Whether a client has this name. */
    public boolean contains(String name) {
        return clients.containsKey(name);
    }

    /** The names of the clients, in order. */
    public Set<String> names() {
        return clients.keySet();
    }

    private Client client(String name) {
        Client client = clients.get(name);
        if (client == null) {
            throw new IllegalArgumentException("No client '" + name + "': set jwt.client.registrations." + name
                    + (clients.isEmpty() ? "" : " (clients: " + String.join(", ", clients.keySet()) + ")"));
        }
        return client;
    }
}

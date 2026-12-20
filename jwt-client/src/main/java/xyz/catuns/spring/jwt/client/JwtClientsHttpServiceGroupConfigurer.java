package xyz.catuns.spring.jwt.client;

import org.springframework.web.client.RestClient;
import org.springframework.web.client.support.RestClientHttpServiceGroupConfigurer;

/**
 * Authenticates the requests of each HTTP service group (an {@code @ImportHttpServices} group) that
 * has a client of the same name. The group's base URL comes from its own configuration, such as
 * {@code spring.http.serviceclient.<group>.base-url}.
 */
public final class JwtClientsHttpServiceGroupConfigurer implements RestClientHttpServiceGroupConfigurer {

    private final JwtClients clients;

    public JwtClientsHttpServiceGroupConfigurer(JwtClients clients) {
        this.clients = clients;
    }

    @Override
    public void configureGroups(Groups<RestClient.Builder> groups) {
        groups.filter(group -> clients.contains(group.name()))
                .forEachClient((group, builder) -> builder.requestInterceptor(clients.interceptor(group.name())));
    }
}

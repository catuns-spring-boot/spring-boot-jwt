package xyz.catuns.spring.jwt.autoconfigure;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.web.client.RestClient;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtClientProperties;
import xyz.catuns.spring.jwt.client.ApiKeyInterceptor;
import xyz.catuns.spring.jwt.client.ClientCredentialsInterceptors;
import xyz.catuns.spring.jwt.client.JwtClients;
import xyz.catuns.spring.jwt.client.JwtClientsHttpServiceGroupConfigurer;
import xyz.catuns.spring.jwt.client.ServiceTokenInterceptor;
import xyz.catuns.spring.jwt.client.ServiceTokenProvider;
import xyz.catuns.spring.jwt.client.TokenRelayInterceptors;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Outgoing clients from {@code jwt.client.registrations}: {@link JwtClients}, and the same
 * authentication for HTTP service groups of the same name. Service tokens are signed by this
 * service's {@link TokenIssuer}; client credentials tokens come from
 * {@code spring.security.oauth2.client} registrations; API keys are sent as configured.
 */
@AutoConfiguration(after = JwtAutoConfiguration.class, afterName = {
        "org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration",
        "org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration",
        // Its OAuth2AuthorizedClientRepository, for token relay; JwtBffAutoConfiguration runs before it
        "org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration",
        "xyz.catuns.spring.jwt.autoconfigure.JwtBffAutoConfiguration"})
@ConditionalOnClass({JwtClients.class, RestClient.class})
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(JwtClientProperties.class)
public class JwtClientAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public JwtClients jwtClients(JwtClientProperties properties, ObjectProvider<TokenIssuer> issuer,
                                 ObjectProvider<ClientCredentialsInterceptors> clientCredentials,
                                 ObjectProvider<TokenRelayInterceptors> tokenRelay,
                                 ObjectProvider<RestClient.Builder> builders, ObjectProvider<Clock> clock) {
        Map<String, JwtClients.Client> clients = new LinkedHashMap<>();
        properties.registrations().forEach((name, registration) -> {
            try {
                clients.put(name, new JwtClients.Client(
                        interceptor(name, registration, issuer, clientCredentials, tokenRelay, clock),
                        registration.baseUrl()));
            } catch (IllegalArgumentException ex) {
                throw new IllegalStateException("Invalid jwt.client.registrations." + name + ": " + ex.getMessage(), ex);
            }
        });
        return new JwtClients(clients, () -> builders.getIfAvailable(RestClient::builder));
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtClientsHttpServiceGroupConfigurer jwtClientsHttpServiceGroupConfigurer(JwtClients clients) {
        return new JwtClientsHttpServiceGroupConfigurer(clients);
    }

    private static ClientHttpRequestInterceptor interceptor(String name, JwtClientProperties.Registration registration,
                                                            ObjectProvider<TokenIssuer> issuer,
                                                            ObjectProvider<ClientCredentialsInterceptors> clientCredentials,
                                                            ObjectProvider<TokenRelayInterceptors> tokenRelay,
                                                            ObjectProvider<Clock> clock) {
        if (registration.type() != JwtClientProperties.Type.API_KEY && registration.apiKey() != null) {
            throw new IllegalArgumentException("api-key is only read by type api-key");
        }
        return switch (registration.type()) {
            case SERVICE_TOKEN -> {
                if (registration.registrationId() != null) {
                    throw new IllegalArgumentException("registration-id is only read by type client-credentials");
                }
                TokenIssuer tokenIssuer = issuer.getIfAvailable();
                if (tokenIssuer == null) {
                    throw new IllegalArgumentException("a service-token is signed by this service: "
                            + "set jwt.keys and jwt.issuer");
                }
                yield new ServiceTokenInterceptor(new ServiceTokenProvider(tokenIssuer, registration.audience(),
                        registration.scopes(), registration.expiration(), clock.getIfAvailable(Clock::systemUTC)));
            }
            case CLIENT_CREDENTIALS -> {
                if (registration.audience() != null || !registration.scopes().isEmpty()) {
                    throw new IllegalArgumentException("audience and scopes are only read by type service-token: "
                            + "set them on the spring.security.oauth2.client registration");
                }
                ClientCredentialsInterceptors interceptors = clientCredentials.getIfAvailable();
                if (interceptors == null) {
                    throw new IllegalArgumentException("client-credentials needs spring-boot-starter-security-oauth2-client "
                            + "and a spring.security.oauth2.client.registration");
                }
                yield interceptors.interceptor(registration.registrationId() == null ? name : registration.registrationId());
            }
            case API_KEY -> {
                if (registration.audience() != null || !registration.scopes().isEmpty()
                        || registration.registrationId() != null) {
                    throw new IllegalArgumentException("audience, scopes and registration-id are not read by type api-key: "
                            + "the called service gives the key its scopes");
                }
                yield new ApiKeyInterceptor(registration.headerName(), registration.apiKey());
            }
            case TOKEN_RELAY -> {
                if (registration.audience() != null || !registration.scopes().isEmpty()) {
                    throw new IllegalArgumentException("audience and scopes are not read by type token-relay: "
                            + "the login registration's scopes apply");
                }
                TokenRelayInterceptors interceptors = tokenRelay.getIfAvailable();
                if (interceptors == null) {
                    throw new IllegalArgumentException("token-relay needs spring-boot-starter-security-oauth2-client, "
                            + "a spring.security.oauth2.client.registration and a servlet web application");
                }
                yield interceptors.interceptor(registration.registrationId() == null ? name : registration.registrationId());
            }
        };
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({ClientCredentialsInterceptors.class, OAuth2AuthorizedClientService.class})
    static class ClientCredentialsConfiguration {

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnBean({ClientRegistrationRepository.class, OAuth2AuthorizedClientService.class})
        ClientCredentialsInterceptors jwtClientCredentialsInterceptors(ClientRegistrationRepository registrations,
                                                                       OAuth2AuthorizedClientService authorizedClients) {
            return new ClientCredentialsInterceptors(registrations, authorizedClients);
        }

        @Bean
        @ConditionalOnMissingBean
        @ConditionalOnClass(name = "jakarta.servlet.http.HttpServletRequest")
        @ConditionalOnBean({ClientRegistrationRepository.class, OAuth2AuthorizedClientRepository.class})
        TokenRelayInterceptors jwtTokenRelayInterceptors(ClientRegistrationRepository registrations,
                                                         OAuth2AuthorizedClientRepository authorizedClients) {
            return new TokenRelayInterceptors(registrations, authorizedClients);
        }
    }
}

package xyz.catuns.spring.jwt.client;

import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;

/**
 * Interceptors that relay the logged-in user's access token, as a backend for a frontend does: the
 * token of the current request's user for a registration, refreshed with its refresh token when it
 * has expired. Only during a request of a logged-in user.
 */
public final class TokenRelayInterceptors {

    private final ClientRegistrationRepository registrations;
    private final OAuth2AuthorizedClientRepository authorizedClients;
    private final DefaultOAuth2AuthorizedClientManager manager;

    public TokenRelayInterceptors(ClientRegistrationRepository registrations,
                                  OAuth2AuthorizedClientRepository authorizedClients) {
        this.registrations = registrations;
        this.authorizedClients = authorizedClients;
        this.manager = new DefaultOAuth2AuthorizedClientManager(registrations, authorizedClients);
        this.manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
                .authorizationCode().refreshToken().build());
    }

    /**
     * An interceptor for one login registration.
     *
     * @throws IllegalArgumentException if the registration does not exist
     */
    public ClientHttpRequestInterceptor interceptor(String registrationId) {
        ClientRegistration registration = registrations.findByRegistrationId(registrationId);
        if (registration == null) {
            throw new IllegalArgumentException("No spring.security.oauth2.client.registration." + registrationId);
        }
        OAuth2ClientHttpRequestInterceptor interceptor = new OAuth2ClientHttpRequestInterceptor(manager);
        interceptor.setClientRegistrationIdResolver(request -> registrationId);
        interceptor.setAuthorizationFailureHandler(
                OAuth2ClientHttpRequestInterceptor.authorizationFailureHandler(authorizedClients));
        return interceptor;
    }
}

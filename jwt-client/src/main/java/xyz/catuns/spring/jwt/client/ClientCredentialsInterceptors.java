package xyz.catuns.spring.jwt.client;

import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

/**
 * Interceptors that send a client credentials token from an identity provider, for a registration of
 * {@code spring.security.oauth2.client.registration.*}.
 * <p>
 * The token belongs to this service, not to the user of the current request: it is requested and
 * cached for the registration alone, outside any HTTP request, and dropped when the called service
 * answers 401.
 */
public final class ClientCredentialsInterceptors {

    private final ClientRegistrationRepository registrations;
    private final OAuth2AuthorizedClientService authorizedClients;
    private final AuthorizedClientServiceOAuth2AuthorizedClientManager manager;

    public ClientCredentialsInterceptors(ClientRegistrationRepository registrations,
                                         OAuth2AuthorizedClientService authorizedClients) {
        this.registrations = registrations;
        this.authorizedClients = authorizedClients;
        // Its default provider is client credentials only
        this.manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, authorizedClients);
    }

    /**
     * An interceptor for one registration.
     *
     * @throws IllegalArgumentException if the registration does not exist or is not client credentials
     */
    public ClientHttpRequestInterceptor interceptor(String registrationId) {
        ClientRegistration registration = registrations.findByRegistrationId(registrationId);
        if (registration == null) {
            throw new IllegalArgumentException("No spring.security.oauth2.client.registration." + registrationId);
        }
        if (!AuthorizationGrantType.CLIENT_CREDENTIALS.equals(registration.getAuthorizationGrantType())) {
            throw new IllegalArgumentException("spring.security.oauth2.client.registration." + registrationId
                    + " must use authorization-grant-type client_credentials, not "
                    + registration.getAuthorizationGrantType().getValue());
        }
        Authentication service = new AnonymousAuthenticationToken("jwt-client", "jwt-client:" + registrationId,
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        OAuth2ClientHttpRequestInterceptor interceptor = new OAuth2ClientHttpRequestInterceptor(manager);
        interceptor.setClientRegistrationIdResolver(request -> registrationId);
        interceptor.setPrincipalResolver(request -> service);
        interceptor.setAuthorizationFailureHandler(
                OAuth2ClientHttpRequestInterceptor.authorizationFailureHandler(authorizedClients));
        return interceptor;
    }
}

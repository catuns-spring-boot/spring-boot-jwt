package xyz.catuns.spring.jwt.bff;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.Map;

/**
 * Logout for a single-page application, answered with JSON rather than a redirect an XHR would
 * follow. When the identity provider supports OpenID Connect RP-initiated logout, the answer is
 * {@code 200 {"logout_url": "..."}}: the application sends the browser there to end the provider's
 * session too. Otherwise {@code 204}: this session has ended.
 */
public final class BffLogoutSuccessHandler implements LogoutSuccessHandler {

    private final ClientRegistrationRepository registrations;
    private final String postLogoutRedirectUri;
    private final ObjectMapper objectMapper;

    /**
     * @param postLogoutRedirectUri where the provider sends the browser after logout, absolute or
     *                              relative to this application, such as {@code /}
     */
    public BffLogoutSuccessHandler(ClientRegistrationRepository registrations, String postLogoutRedirectUri,
                                   ObjectMapper objectMapper) {
        this.registrations = registrations;
        this.postLogoutRedirectUri = postLogoutRedirectUri;
        this.objectMapper = objectMapper;
    }

    @Override
    public void onLogoutSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        String logoutUrl = endSessionUrl(request, authentication);
        if (logoutUrl == null) {
            response.setStatus(HttpStatus.NO_CONTENT.value());
            return;
        }
        response.setStatus(HttpStatus.OK.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), Map.of("logout_url", logoutUrl));
    }

    private String endSessionUrl(HttpServletRequest request, Authentication authentication) {
        if (!(authentication instanceof OAuth2AuthenticationToken oauth2)
                || !(oauth2.getPrincipal() instanceof OidcUser user)) {
            return null;
        }
        ClientRegistration registration = registrations.findByRegistrationId(oauth2.getAuthorizedClientRegistrationId());
        Object endSession = registration == null ? null
                : registration.getProviderDetails().getConfigurationMetadata().get("end_session_endpoint");
        if (endSession == null) {
            return null;
        }
        String redirect = UriComponentsBuilder.fromUriString(postLogoutRedirectUri).build().getHost() != null
                ? postLogoutRedirectUri
                : UriComponentsBuilder.fromUriString(request.getRequestURL().toString())
                        .replacePath(request.getContextPath() + postLogoutRedirectUri).replaceQuery(null).toUriString();
        return UriComponentsBuilder.fromUriString(endSession.toString())
                .queryParam("id_token_hint", user.getIdToken().getTokenValue())
                .queryParam("client_id", registration.getClientId())
                .queryParam("post_logout_redirect_uri", redirect)
                .encode().build().toUriString();
    }
}

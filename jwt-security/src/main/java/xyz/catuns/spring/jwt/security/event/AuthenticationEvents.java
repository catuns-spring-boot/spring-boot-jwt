package xyz.catuns.spring.jwt.security.event;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthenticationToken;

/**
 * Publishes a {@link JwtAuthenticationSuccessEvent} or {@link JwtAuthenticationFailureEvent} for
 * each bearer token and API key, and logs failures at debug with their reason.
 */
public final class AuthenticationEvents {

    /** Authenticated by a bearer token. */
    public static final String BEARER = "bearer";
    /** Authenticated by an API key. */
    public static final String API_KEY = "api-key";
    /** The issuer tag of an API key, which has none. */
    public static final String NO_ISSUER = "none";

    private static final Logger log = LoggerFactory.getLogger(AuthenticationEvents.class);

    private final ApplicationEventPublisher publisher;

    public AuthenticationEvents(ApplicationEventPublisher publisher) {
        this.publisher = publisher;
    }

    /** A manager that publishes the outcome of each authentication by the delegate. */
    public AuthenticationManager publishing(AuthenticationManager delegate) {
        return authentication -> {
            Authentication result;
            try {
                result = delegate.authenticate(authentication);
            } catch (AuthenticationException ex) {
                failure(authentication, ex);
                throw ex;
            }
            success(result);
            return result;
        };
    }

    public void success(Authentication authentication) {
        if (authentication == null || authentication instanceof AnonymousAuthenticationToken) {
            return;
        }
        String issuer = NO_ISSUER;
        if (authentication instanceof JwtAuthenticationToken jwt && jwt.getToken().getIssuer() != null) {
            issuer = jwt.getToken().getIssuer().toString();
        }
        publisher.publishEvent(new JwtAuthenticationSuccessEvent(authentication, method(authentication), issuer));
    }

    public void failure(Authentication authentication, AuthenticationException exception) {
        AuthenticationFailureReason reason = AuthenticationFailureReason.of(exception, authentication);
        String method = method(authentication);
        log.debug("Rejected {} credentials: {}", method, reason.tag());
        // Never the credential itself: a bearer token's name is the token
        publisher.publishEvent(new JwtAuthenticationFailureEvent(new RejectedCredentials(method), exception, method, reason));
    }

    private static String method(Authentication authentication) {
        return authentication instanceof ApiKeyAuthenticationToken ? API_KEY : BEARER;
    }
}

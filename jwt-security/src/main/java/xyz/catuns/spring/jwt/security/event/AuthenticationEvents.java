package xyz.catuns.spring.jwt.security.event;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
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
    /** A login with a username and password. */
    public static final String PASSWORD = "password";
    /** A login renewed with a refresh token. */
    public static final String REFRESH_TOKEN = "refresh-token";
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
        success(authentication, method(authentication));
    }

    /** A success by a method of its own, such as {@link #PASSWORD}. */
    public void success(Authentication authentication, String method) {
        if (authentication == null || authentication instanceof AnonymousAuthenticationToken) {
            return;
        }
        String issuer = NO_ISSUER;
        // As a string: iss is a StringOrURI, and getIssuer() fails for a name such as "orders"
        if (authentication instanceof JwtAuthenticationToken jwt && jwt.getToken().hasClaim(JwtClaimNames.ISS)) {
            issuer = jwt.getToken().getClaimAsString(JwtClaimNames.ISS);
        }
        publisher.publishEvent(new JwtAuthenticationSuccessEvent(authentication, method, issuer));
    }

    public void failure(Authentication authentication, AuthenticationException exception) {
        failure(method(authentication), AuthenticationFailureReason.of(exception, authentication), exception);
    }

    /** A failure by a method of its own, with its reason. */
    public void failure(String method, AuthenticationFailureReason reason, AuthenticationException exception) {
        log.debug("Rejected {} credentials: {}", method, reason.tag());
        // Never the credential itself: a bearer token's name is the token
        publisher.publishEvent(new JwtAuthenticationFailureEvent(new RejectedCredentials(method), exception, method, reason));
    }

    private static String method(Authentication authentication) {
        return authentication instanceof ApiKeyAuthenticationToken ? API_KEY : BEARER;
    }
}

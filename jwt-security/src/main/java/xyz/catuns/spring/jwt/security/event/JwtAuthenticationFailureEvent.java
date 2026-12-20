package xyz.catuns.spring.jwt.security.event;

import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * A bearer token or API key was rejected, and why. Spring Boot Actuator audits it as
 * {@code AUTHENTICATION_FAILURE}. Its authentication is {@link RejectedCredentials}, never the
 * rejected credential.
 */
public class JwtAuthenticationFailureEvent extends AbstractAuthenticationFailureEvent {

    private final String method;
    private final AuthenticationFailureReason reason;

    /** @param method {@code bearer} or {@code api-key} */
    public JwtAuthenticationFailureEvent(Authentication authentication, AuthenticationException exception,
                                         String method, AuthenticationFailureReason reason) {
        super(authentication, exception);
        this.method = method;
        this.reason = reason;
    }

    public String getMethod() {
        return method;
    }

    public AuthenticationFailureReason getReason() {
        return reason;
    }
}

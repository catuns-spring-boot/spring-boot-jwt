package xyz.catuns.spring.jwt.security.event;

import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;

/**
 * A request authenticated with a bearer token or an API key. Spring Boot Actuator audits it as
 * {@code AUTHENTICATION_SUCCESS}.
 */
public class JwtAuthenticationSuccessEvent extends AuthenticationSuccessEvent {

    private final String method;
    private final String issuer;

    /**
     * @param method {@code bearer} or {@code api-key}
     * @param issuer the token's trusted issuer; {@code none} for an API key
     */
    public JwtAuthenticationSuccessEvent(Authentication authentication, String method, String issuer) {
        super(authentication);
        this.method = method;
        this.issuer = issuer;
    }

    public String getMethod() {
        return method;
    }

    public String getIssuer() {
        return issuer;
    }
}

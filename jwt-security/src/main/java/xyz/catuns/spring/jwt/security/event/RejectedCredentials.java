package xyz.catuns.spring.jwt.security.event;

import org.springframework.security.authentication.AbstractAuthenticationToken;

import java.util.List;

/**
 * The authentication of a failure event, in place of the rejected credential: a bearer token's
 * name is the token itself, and audit events record the name. Its name is {@code unknown}.
 */
public final class RejectedCredentials extends AbstractAuthenticationToken {

    /** The name of every rejected credential. */
    public static final String NAME = "unknown";

    private final String method;

    public RejectedCredentials(String method) {
        super(List.of());
        this.method = method;
        setAuthenticated(false);
    }

    /** {@code bearer} or {@code api-key}. */
    public String getMethod() {
        return method;
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getPrincipal() {
        return NAME;
    }

    @Override
    public String getName() {
        return NAME;
    }
}

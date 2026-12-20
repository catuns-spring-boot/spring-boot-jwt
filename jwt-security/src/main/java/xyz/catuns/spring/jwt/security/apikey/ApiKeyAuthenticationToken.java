package xyz.catuns.spring.jwt.security.apikey;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import xyz.catuns.spring.jwt.core.apikey.ApiKey;

import java.util.Collection;
import java.util.List;

/**
 * An API key: before authentication the presented key, after it the stored key and its authorities.
 * The presented key is erased once the request is authenticated.
 */
public final class ApiKeyAuthenticationToken extends AbstractAuthenticationToken {

    private final ApiKey apiKey;
    private String presentedKey;

    private ApiKeyAuthenticationToken(String presentedKey) {
        super(List.of());
        this.presentedKey = presentedKey;
        this.apiKey = null;
        setAuthenticated(false);
    }

    private ApiKeyAuthenticationToken(ApiKey apiKey, Collection<? extends GrantedAuthority> authorities) {
        super(authorities);
        this.apiKey = apiKey;
        super.setAuthenticated(true);
    }

    /** A key presented by a request, not yet checked. */
    public static ApiKeyAuthenticationToken unauthenticated(String presentedKey) {
        return new ApiKeyAuthenticationToken(presentedKey);
    }

    /** A checked key. */
    public static ApiKeyAuthenticationToken authenticated(ApiKey apiKey, Collection<? extends GrantedAuthority> authorities) {
        return new ApiKeyAuthenticationToken(apiKey, authorities);
    }

    @Override
    public Object getCredentials() {
        return presentedKey;
    }

    /** The stored key's principal, or {@code null} before authentication. */
    @Override
    public Object getPrincipal() {
        return apiKey == null ? null : apiKey.principal();
    }

    @Override
    public String getName() {
        return apiKey == null ? "" : apiKey.principal();
    }

    /** The stored key, or {@code null} before authentication. */
    public ApiKey getApiKey() {
        return apiKey;
    }

    @Override
    public void setAuthenticated(boolean authenticated) {
        if (authenticated) {
            throw new IllegalArgumentException("Use ApiKeyAuthenticationToken.authenticated(...)");
        }
        super.setAuthenticated(false);
    }

    @Override
    public void eraseCredentials() {
        super.eraseCredentials();
        presentedKey = null;
    }
}

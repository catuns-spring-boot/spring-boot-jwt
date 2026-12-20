package xyz.catuns.spring.jwt.security.apikey;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import xyz.catuns.spring.jwt.core.apikey.ApiKey;
import xyz.catuns.spring.jwt.core.apikey.ApiKeyStore;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;

import java.time.Clock;
import java.util.List;

/**
 * Checks a presented API key against the store, by its hash. An unknown and an expired key fail the
 * same way: the error never says which.
 */
public final class ApiKeyAuthenticationProvider implements AuthenticationProvider {

    private final ApiKeyStore store;
    private final Clock clock;

    public ApiKeyAuthenticationProvider(ApiKeyStore store, Clock clock) {
        if (store == null) {
            throw new IllegalArgumentException("An ApiKeyStore is required");
        }
        this.store = store;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        Object presented = authentication.getCredentials();
        if (!(presented instanceof String key) || key.isBlank()) {
            throw new BadCredentialsException("Invalid API key");
        }
        ApiKey apiKey = store.findByHash(ApiKeys.hash(key))
                .filter(found -> !found.isExpired(clock.instant()))
                .orElseThrow(() -> new BadCredentialsException("Invalid API key"));
        List<GrantedAuthority> authorities = apiKey.scopes().stream()
                .<GrantedAuthority>map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
                .toList();
        return ApiKeyAuthenticationToken.authenticated(apiKey, authorities);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return ApiKeyAuthenticationToken.class.isAssignableFrom(authentication);
    }
}

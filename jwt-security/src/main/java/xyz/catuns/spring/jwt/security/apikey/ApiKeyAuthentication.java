package xyz.catuns.spring.jwt.security.apikey;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.web.AuthenticationEntryPoint;
import xyz.catuns.spring.jwt.core.apikey.ApiKeyStore;
import xyz.catuns.spring.jwt.security.event.AuthenticationEvents;

import java.time.Clock;

/**
 * API key authentication for a security filter chain: where requests carry the key, and the store
 * that checks it. {@code JwtSecurityConfigurer} adds its filter to each chain.
 *
 * @param headerName the request header that carries the key, such as {@code X-API-Key}
 * @param store      the stored keys
 * @param clock      the time, for expiry
 * @param events     publishes the outcome of each authentication; {@code null} for none
 */
public record ApiKeyAuthentication(String headerName, ApiKeyStore store, Clock clock, AuthenticationEvents events) {

    /** The default header. */
    public static final String DEFAULT_HEADER_NAME = "X-API-Key";

    public ApiKeyAuthentication {
        if (headerName == null || headerName.isBlank()) {
            throw new IllegalArgumentException("API keys need a header name");
        }
        if (store == null) {
            throw new IllegalArgumentException("API keys need an ApiKeyStore");
        }
        clock = clock == null ? Clock.systemUTC() : clock;
    }

    public ApiKeyAuthentication(ApiKeyStore store) {
        this(DEFAULT_HEADER_NAME, store, Clock.systemUTC(), null);
    }

    /** A filter that answers invalid keys through this entry point. */
    public ApiKeyAuthenticationFilter filter(AuthenticationEntryPoint entryPoint) {
        AuthenticationManager manager = new ProviderManager(new ApiKeyAuthenticationProvider(store, clock));
        return new ApiKeyAuthenticationFilter(headerName, events == null ? manager : events.publishing(manager), entryPoint);
    }
}

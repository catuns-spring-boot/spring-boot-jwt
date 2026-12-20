package xyz.catuns.spring.jwt.security.authentication;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerAuthenticationManagerResolver;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;
import xyz.catuns.spring.jwt.security.event.AuthenticationEvents;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Picks the authentication for each bearer token by its {@code iss}: a token from an issuer that is
 * not trusted is rejected before its signature is checked, so no keys are fetched for it.
 */
public final class TrustedIssuersAuthenticationManagerResolver
        implements AuthenticationManagerResolver<HttpServletRequest> {

    private final TrustedIssuers issuers;
    private final JwtIssuerAuthenticationManagerResolver delegate;
    private final AuthenticationEvents events;

    public TrustedIssuersAuthenticationManagerResolver(TrustedIssuers issuers) {
        this(issuers, null);
    }

    /**
     * @param events publishes the outcome of each authentication, untrusted issuers and malformed
     *               tokens included; {@code null} for none
     */
    public TrustedIssuersAuthenticationManagerResolver(TrustedIssuers issuers, AuthenticationEvents events) {
        this.issuers = issuers;
        this.events = events;
        Map<String, AuthenticationManager> managers = new LinkedHashMap<>();
        for (TrustedIssuer issuer : issuers.all()) {
            managers.put(issuer.issuer(), manager(issuer));
        }
        this.delegate = new JwtIssuerAuthenticationManagerResolver(managers::get);
    }

    private static AuthenticationManager manager(TrustedIssuer issuer) {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(issuer.authorities());
        converter.setPrincipalClaimName(issuer.principalClaim());
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(issuer.decoder());
        provider.setJwtAuthenticationConverter(converter);
        return new ProviderManager(provider);
    }

    @Override
    public AuthenticationManager resolve(HttpServletRequest request) {
        AuthenticationManager manager = delegate.resolve(request);
        return events == null ? manager : events.publishing(manager);
    }

    public TrustedIssuers issuers() {
        return issuers;
    }
}

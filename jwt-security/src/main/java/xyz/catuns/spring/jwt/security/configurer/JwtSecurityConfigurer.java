package xyz.catuns.spring.jwt.security.configurer;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfigurationSource;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthentication;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthenticationFilter;
import xyz.catuns.spring.jwt.security.authentication.TrustedIssuersAuthenticationManagerResolver;
import xyz.catuns.spring.jwt.security.jwks.JwkSetEndpoint;
import xyz.catuns.spring.jwt.security.jwks.JwkSetEndpointFilter;

/**
 * Bearer token authentication for any {@code SecurityFilterChain}:
 * <pre>
 * http.with(JwtSecurityConfigurer.jwt(), Customizer.withDefaults())
 *     .authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
 * </pre>
 * It makes the chain stateless, turns CSRF protection off (bearer tokens are not sent by browsers on
 * their own), applies the {@code corsConfigurationSource} bean if there is one, accepts tokens from
 * the trusted issuers (and API keys, when there is an {@link ApiKeyAuthentication} bean), answers
 * failures with problem details and serves this service's JWK set.
 * Anything not set here comes from the application's beans, as the auto-configuration defines them.
 * Use a new instance for each chain.
 */
public final class JwtSecurityConfigurer extends AbstractHttpConfigurer<JwtSecurityConfigurer, HttpSecurity> {

    public static final String ENTRY_POINT_BEAN_NAME = "jwtAuthenticationEntryPoint";
    public static final String ACCESS_DENIED_HANDLER_BEAN_NAME = "jwtAccessDeniedHandler";
    public static final String CORS_CONFIGURATION_SOURCE_BEAN_NAME = "corsConfigurationSource";

    private AuthenticationManagerResolver<HttpServletRequest> authenticationManagerResolver;
    private AuthenticationEntryPoint authenticationEntryPoint;
    private AccessDeniedHandler accessDeniedHandler;
    private BearerTokenResolver bearerTokenResolver;
    private JwkSetEndpoint jwkSetEndpoint;
    private boolean jwkSetEndpointEnabled = true;
    private boolean csrfDisabled = true;
    private boolean corsEnabled = true;
    private ApiKeyAuthentication apiKeys;
    private boolean apiKeysEnabled = true;
    private boolean extensionsEnabled = true;
    private AuthenticationEntryPoint resolvedEntryPoint;

    public static JwtSecurityConfigurer jwt() {
        return new JwtSecurityConfigurer();
    }

    /** Which issuers' tokens are accepted, and how; by default the trusted issuers bean. */
    public JwtSecurityConfigurer authenticationManagerResolver(AuthenticationManagerResolver<HttpServletRequest> resolver) {
        this.authenticationManagerResolver = resolver;
        return this;
    }

    public JwtSecurityConfigurer authenticationEntryPoint(AuthenticationEntryPoint entryPoint) {
        this.authenticationEntryPoint = entryPoint;
        return this;
    }

    public JwtSecurityConfigurer accessDeniedHandler(AccessDeniedHandler accessDeniedHandler) {
        this.accessDeniedHandler = accessDeniedHandler;
        return this;
    }

    public JwtSecurityConfigurer bearerTokenResolver(BearerTokenResolver bearerTokenResolver) {
        this.bearerTokenResolver = bearerTokenResolver;
        return this;
    }

    public JwtSecurityConfigurer jwkSetEndpoint(JwkSetEndpoint endpoint) {
        this.jwkSetEndpoint = endpoint;
        return this;
    }

    /** Does not serve the JWK set from this chain. */
    public JwtSecurityConfigurer withoutJwkSetEndpoint() {
        this.jwkSetEndpointEnabled = false;
        return this;
    }

    /** Accepts API keys with this configuration; by default the {@link ApiKeyAuthentication} bean, if any. */
    public JwtSecurityConfigurer apiKeys(ApiKeyAuthentication apiKeys) {
        this.apiKeys = apiKeys;
        return this;
    }

    /** Does not accept API keys in this chain. */
    public JwtSecurityConfigurer withoutApiKeys() {
        this.apiKeysEnabled = false;
        return this;
    }

    /** Leaves out the {@link JwtSecurityExtension} beans, such as login endpoints, from this chain. */
    public JwtSecurityConfigurer withoutExtensions() {
        this.extensionsEnabled = false;
        return this;
    }

    /** Leaves CSRF protection as the chain has it: for chains that also accept session cookies. */
    public JwtSecurityConfigurer keepCsrf() {
        this.csrfDisabled = false;
        return this;
    }

    /** Does not apply the {@code corsConfigurationSource} bean. */
    public JwtSecurityConfigurer withoutCors() {
        this.corsEnabled = false;
        return this;
    }

    /**
     * Makes the chain stateless as soon as this configurer is applied. Doing it in {@link #init}
     * is too late: Spring Security's own configurers, added to {@link HttpSecurity} first, have
     * already chosen a session-backed {@code SecurityContextRepository} and {@code RequestCache}
     * by then, and the security context would be saved in an HTTP session.
     */
    @Override
    public void setBuilder(HttpSecurity http) {
        super.setBuilder(http);
        http.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    }

    @Override
    public void init(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        AuthenticationManagerResolver<HttpServletRequest> resolver = authenticationManagerResolver != null
                ? authenticationManagerResolver : requireResolver(context);
        AuthenticationEntryPoint entryPoint = authenticationEntryPoint != null ? authenticationEntryPoint
                : bean(context, ENTRY_POINT_BEAN_NAME, AuthenticationEntryPoint.class, new BearerTokenAuthenticationEntryPoint());
        AccessDeniedHandler deniedHandler = accessDeniedHandler != null ? accessDeniedHandler
                : bean(context, ACCESS_DENIED_HANDLER_BEAN_NAME, AccessDeniedHandler.class, new BearerTokenAccessDeniedHandler());
        this.resolvedEntryPoint = entryPoint;

        http.oauth2ResourceServer(resourceServer -> {
            resourceServer.authenticationManagerResolver(resolver)
                    .authenticationEntryPoint(entryPoint)
                    .accessDeniedHandler(deniedHandler);
            if (bearerTokenResolver != null) {
                resourceServer.bearerTokenResolver(bearerTokenResolver);
            }
        });
        http.exceptionHandling(exceptions -> exceptions
                .authenticationEntryPoint(entryPoint)
                .accessDeniedHandler(deniedHandler));
        if (csrfDisabled) {
            http.csrf(AbstractHttpConfigurer::disable);
        }
        if (corsEnabled && context != null && context.containsBean(CORS_CONFIGURATION_SOURCE_BEAN_NAME)) {
            CorsConfigurationSource source = context.getBean(CORS_CONFIGURATION_SOURCE_BEAN_NAME, CorsConfigurationSource.class);
            http.cors(cors -> cors.configurationSource(source));
        }
    }

    @Override
    public void configure(HttpSecurity http) {
        ApplicationContext context = http.getSharedObject(ApplicationContext.class);
        JwkSetEndpoint endpoint = jwkSetEndpoint;
        if (endpoint == null) {
            endpoint = context == null ? null : context.getBeanProvider(JwkSetEndpoint.class).getIfUnique();
        }
        if (jwkSetEndpointEnabled && endpoint != null) {
            http.addFilterBefore(new JwkSetEndpointFilter(endpoint), BearerTokenAuthenticationFilter.class);
        }
        ApiKeyAuthentication keys = apiKeys;
        if (keys == null) {
            keys = context == null ? null : context.getBeanProvider(ApiKeyAuthentication.class).getIfUnique();
        }
        if (apiKeysEnabled && keys != null) {
            ApiKeyAuthenticationFilter filter = keys.filter(resolvedEntryPoint);
            SecurityContextHolderStrategy strategy = http.getSharedObject(SecurityContextHolderStrategy.class);
            filter.setSecurityContextHolderStrategy(strategy != null ? strategy : SecurityContextHolder.getContextHolderStrategy());
            http.addFilterAfter(filter, BearerTokenAuthenticationFilter.class);
        }
        if (extensionsEnabled && context != null) {
            context.getBeanProvider(JwtSecurityExtension.class).orderedStream()
                    .forEach(extension -> extension.configure(http, resolvedEntryPoint));
        }
    }

    private static AuthenticationManagerResolver<HttpServletRequest> requireResolver(ApplicationContext context) {
        TrustedIssuersAuthenticationManagerResolver resolver = context == null ? null
                : context.getBeanProvider(TrustedIssuersAuthenticationManagerResolver.class).getIfUnique();
        if (resolver == null) {
            throw new IllegalStateException("No trusted issuers for JwtSecurityConfigurer: annotate the application "
                    + "with @EnableJwtSecurity, or set authenticationManagerResolver(...)");
        }
        return resolver;
    }

    private static <T> T bean(ApplicationContext context, String name, Class<T> type, T fallback) {
        if (context == null) {
            return fallback;
        }
        try {
            return context.getBean(name, type);
        } catch (NoSuchBeanDefinitionException ex) {
            return fallback;
        }
    }
}

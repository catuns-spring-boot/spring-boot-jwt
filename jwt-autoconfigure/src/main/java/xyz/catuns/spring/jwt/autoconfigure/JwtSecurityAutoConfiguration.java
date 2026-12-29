package xyz.catuns.spring.jwt.autoconfigure;

import io.micrometer.core.instrument.MeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.autoconfigure.annotation.JwtSecurityMarkerConfiguration;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtProperties;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtSecurityProperties;
import xyz.catuns.spring.jwt.core.apikey.ApiKey;
import xyz.catuns.spring.jwt.core.apikey.ApiKeyStore;
import xyz.catuns.spring.jwt.core.apikey.InMemoryApiKeyStore;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuers;
import xyz.catuns.spring.jwt.security.OrderedSecurityFilterChain;
import xyz.catuns.spring.jwt.security.apikey.ApiKeyAuthentication;
import xyz.catuns.spring.jwt.security.authentication.TrustedIssuersAuthenticationManagerResolver;
import xyz.catuns.spring.jwt.security.configurer.JwtSecurityConfigurer;
import xyz.catuns.spring.jwt.security.event.AuthenticationEvents;
import xyz.catuns.spring.jwt.security.event.AuthenticationMetrics;
import xyz.catuns.spring.jwt.security.jwks.JwkSetEndpoint;
import xyz.catuns.spring.jwt.security.problem.ProblemAccessDeniedHandler;
import xyz.catuns.spring.jwt.security.problem.ProblemAuthenticationEntryPoint;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;
import xyz.catuns.spring.jwt.security.problem.SecurityExceptionAdvice;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * Bearer token security for servlet applications annotated with {@code @EnableJwtSecurity}: the
 * beans {@link JwtSecurityConfigurer} picks up, and a default chain that backs off when the
 * application defines its own {@link SecurityFilterChain}.
 */
@AutoConfiguration(after = JwtAutoConfiguration.class, before = ServletWebSecurityAutoConfiguration.class,
        beforeName = {
        "org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration",
        "org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration",
        // Actuator: its chain covers every request and would make the default JWT chain back off
        "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration"})
@ConditionalOnBean(JwtSecurityMarkerConfiguration.Marker.class)
@EnableConfigurationProperties(JwtSecurityProperties.class)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(HttpSecurity.class)
@ConditionalOnProperty(prefix = "jwt.security", name = "enabled", havingValue = "true", matchIfMissing = true)
public class JwtSecurityAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtSecurityAutoConfiguration.class);

    private final JwtSecurityProperties properties;

    public JwtSecurityAutoConfiguration(JwtSecurityProperties properties) {
        this.properties = properties;
        log.debug("Registering JwtSecurityAutoConfiguration {}", properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public ProblemResponses jwtProblemResponses(ObjectMapper objectMapper) {
        return new ProblemResponses(objectMapper, properties.problem().includeMessage());
    }

    @Bean(JwtSecurityConfigurer.ENTRY_POINT_BEAN_NAME)
    @ConditionalOnMissingBean(name = JwtSecurityConfigurer.ENTRY_POINT_BEAN_NAME)
    public AuthenticationEntryPoint jwtAuthenticationEntryPoint(ProblemResponses problems) {
        return new ProblemAuthenticationEntryPoint(problems);
    }

    @Bean(JwtSecurityConfigurer.ACCESS_DENIED_HANDLER_BEAN_NAME)
    @ConditionalOnMissingBean(name = JwtSecurityConfigurer.ACCESS_DENIED_HANDLER_BEAN_NAME)
    public AccessDeniedHandler jwtAccessDeniedHandler(ProblemResponses problems) {
        return new ProblemAccessDeniedHandler(problems);
    }

    /** Ahead of catch-all exception handlers, which would turn security failures into 500. */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 100)
    @ConditionalOnMissingBean
    public SecurityExceptionAdvice jwtSecurityExceptionAdvice(AuthenticationEntryPoint jwtAuthenticationEntryPoint,
                                                              AccessDeniedHandler jwtAccessDeniedHandler) {
        return new SecurityExceptionAdvice(jwtAuthenticationEntryPoint, jwtAccessDeniedHandler);
    }

    @Bean
    @ConditionalOnMissingBean
    public BearerTokenResolver bearerTokenResolver() {
        DefaultBearerTokenResolver resolver = new DefaultBearerTokenResolver();
        resolver.setBearerTokenHeaderName(properties.bearer().headerName());
        return resolver;
    }

    @Bean
    @ConditionalOnMissingBean
    public TrustedIssuersAuthenticationManagerResolver trustedIssuersAuthenticationManagerResolver(
            TrustedIssuers issuers, AuthenticationEvents events) {
        log.debug("Accepting tokens from {}", issuers);
        return new TrustedIssuersAuthenticationManagerResolver(issuers, events);
    }

    /** Success and failure events for bearer tokens and API keys; Actuator audits them. */
    @Bean
    @ConditionalOnMissingBean
    public AuthenticationEvents jwtAuthenticationEvents(ApplicationEventPublisher publisher) {
        return new AuthenticationEvents(publisher);
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(JwtKeys.class)
    @ConditionalOnProperty(prefix = "jwt.jwks", name = "enabled", havingValue = "true", matchIfMissing = true)
    public JwkSetEndpoint jwkSetEndpoint(JwtKeys keys, JwtProperties jwtProperties) {
        // An HMAC secret is never published: there is nothing to serve
        return keys.isAsymmetric() ? new JwkSetEndpoint(jwtProperties.jwks().path(), keys.publicJwkSet()) : null;
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(OnApiKeysConfigured.class)
    public ApiKeyStore apiKeyStore() {
        List<ApiKey> keys = new ArrayList<>();
        for (JwtSecurityProperties.Key key : properties.apiKeys().keys()) {
            try {
                if (key.name() == null || key.name().isBlank()) {
                    throw new IllegalArgumentException("name is required");
                }
                keys.add(new ApiKey(key.hash(), key.name(), new LinkedHashSet<>(key.scopes()), null));
            } catch (IllegalArgumentException ex) {
                throw new IllegalStateException("Invalid jwt.security.api-keys.keys entry '" + key.name() + "': "
                        + ex.getMessage(), ex);
            }
        }
        try {
            return new InMemoryApiKeyStore(keys);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("Invalid jwt.security.api-keys.keys: " + ex.getMessage(), ex);
        }
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(ApiKeyStore.class)
    @ConditionalOnProperty(prefix = "jwt.security.api-keys", name = "enabled", havingValue = "true", matchIfMissing = true)
    public ApiKeyAuthentication apiKeyAuthentication(ApiKeyStore store, ObjectProvider<Clock> clock,
                                                     AuthenticationEvents events) {
        return new ApiKeyAuthentication(properties.apiKeys().headerName(), store, clock.getIfAvailable(Clock::systemUTC),
                events);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(MeterRegistry.class)
    static class MetricsConfiguration {

        /** {@code jwt.authentication} counts, when the application has a MeterRegistry. */
        @Bean
        @ConditionalOnMissingBean
        AuthenticationMetrics jwtAuthenticationMetrics(ObjectProvider<MeterRegistry> registry) {
            return new AuthenticationMetrics(registry::getIfUnique);
        }
    }

    /** Any entry of {@code jwt.security.api-keys.keys}, complete or not, so a bad one fails startup. */
    static class OnApiKeysConfigured extends SpringBootCondition {

        @Override
        public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
            boolean configured = Binder.get(context.getEnvironment())
                    .bind("jwt.security.api-keys.keys", Bindable.listOf(Map.class)).isBound();
            return configured ? ConditionOutcome.match("jwt.security.api-keys.keys is set")
                    : ConditionOutcome.noMatch("jwt.security.api-keys.keys is not set");
        }
    }

    /** No cross-origin access unless {@code jwt.security.cors.allowed-origins} is set. */
    @Bean(JwtSecurityConfigurer.CORS_CONFIGURATION_SOURCE_BEAN_NAME)
    // By name, as Spring Security looks it up: Spring MVC's HandlerMappingIntrospector is a CorsConfigurationSource too
    @ConditionalOnMissingBean(name = JwtSecurityConfigurer.CORS_CONFIGURATION_SOURCE_BEAN_NAME)
    @ConditionalOnProperty(prefix = "jwt.security.cors", name = "enabled", havingValue = "true", matchIfMissing = true)
    public CorsConfigurationSource corsConfigurationSource() {
        JwtSecurityProperties.Cors cors = properties.cors();
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        CorsConfiguration config = new CorsConfiguration();
        // No allowed origins: cross-origin requests are rejected with 403; same-origin ones are not CORS requests
        config.setAllowedOrigins(cors.allowedOrigins());
        config.setAllowedMethods(cors.allowedMethods());
        config.setAllowedHeaders(cors.allowedHeaders().isEmpty() ? List.of("*") : cors.allowedHeaders());
        config.setAllowCredentials(cors.allowCredentials());
        config.setMaxAge(cors.maxAge());
        source.registerCorsConfiguration("/**", config);
        return source;
    }

    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnProperty(prefix = "jwt.security.chain", name = "enabled", havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain jwtSecurityFilterChain(HttpSecurity http, JwtProperties jwtProperties) {
        JwtSecurityConfigurer jwt = JwtSecurityConfigurer.jwt();
        if (!properties.cors().enabled()) {
            jwt.withoutCors();
        }
        http.with(jwt, Customizer.withDefaults());

        List<String> publicPaths = new ArrayList<>(properties.publicPaths());
        http.authorizeHttpRequests(auth -> {
            if (!publicPaths.isEmpty()) {
                auth.requestMatchers(publicPaths.toArray(String[]::new)).permitAll();
            }
            auth.anyRequest().authenticated();
        });
        return new OrderedSecurityFilterChain(http.build(), properties.chain().order());
    }
}

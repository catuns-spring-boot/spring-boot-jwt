package xyz.catuns.spring.jwt.autoconfigure;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import tools.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import xyz.catuns.spring.jwt.autoconfigure.annotation.JwtSecurityMarkerConfiguration;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.servlet.HandlerExceptionResolver;
import xyz.catuns.spring.jwt.autoconfigure.properties.JwtSecurityProperties;
import xyz.catuns.spring.jwt.security.OrderedSecurityFilterChain;
import xyz.catuns.spring.jwt.core.provider.TokenProvider;
import xyz.catuns.spring.jwt.security.exception.handler.JwtAccessDeniedHandler;
import xyz.catuns.spring.jwt.security.exception.handler.JwtAuthenticationEntryPoint;
import xyz.catuns.spring.jwt.security.configurer.JwtExceptionHandlingConfigurer;
import xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer;
import xyz.catuns.spring.jwt.security.configurer.JwtSecurityConfigurer;

import java.util.List;

/**
 * <h1>JWT Security Auto-Configuration</h1>
 *
 * <p>
 * Conditionally configures:
 * <ul>
 *      <li>Security filter chain</li>
 *      <li>Filter configurer</li>
 *      <li>Exception handling</li>
 *      <li>CORS</li>
 * </ul>
 * Only applies when:
 * <ul>
 *      <li>This is a web application</li>
 *      <li>Spring Security is on classpath</li>
 *      <li>JWT security is enabled via properties</li>
 *      <li>JwtUtil bean exists</li>
 * </ul>
 * </p>
 */
@AutoConfiguration(after = JwtAutoConfiguration.class, before = ServletWebSecurityAutoConfiguration.class)
@ConditionalOnBean(JwtSecurityMarkerConfiguration.Marker.class)
@EnableConfigurationProperties(JwtSecurityProperties.class)
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnWebApplication
@ConditionalOnClass(HttpSecurity.class)
@ConditionalOnProperty(prefix = "jwt.security", name = "enabled", havingValue = "true", matchIfMissing = true)
public class JwtSecurityAutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(JwtSecurityAutoConfiguration.class);

    private final JwtSecurityProperties properties;

    public JwtSecurityAutoConfiguration(JwtSecurityProperties properties) {
        this.properties = properties;
        log.debug("Registering JwtSecurityAutoConfiguration {}", properties);
    }

    /**
     * Default JWT authentication entry point
     * Handles 401 Unauthorized responses
     */
    @Bean
    @ConditionalOnMissingBean(name = "jwtAuthenticationEntryPoint")
    public AuthenticationEntryPoint jwtAuthenticationEntryPoint(ObjectMapper objectMapper) {
        log.debug("Registering AuthenticationEntryPoint");
        return new JwtAuthenticationEntryPoint(objectMapper, properties.exception());
    }

    /**
     * Default JWT access denied handler
     * Handles 403 Forbidden responses
     */
    @Bean
    @ConditionalOnMissingBean(name = "jwtAccessDeniedHandler")
    public AccessDeniedHandler jwtAccessDeniedHandler(ObjectMapper objectMapper) {
        log.debug("Registering AccessDeniedHandler");
        return new JwtAccessDeniedHandler(objectMapper, properties.exception());
    }

    /**
     * Default CORS configuration source
     */
    @Bean
    // By name, as Spring Security looks it up: Spring MVC's HandlerMappingIntrospector is a CorsConfigurationSource too
    @ConditionalOnMissingBean(name = "corsConfigurationSource")
    @ConditionalOnProperty(prefix = "jwt.security.cors", name = "enabled", havingValue = "true", matchIfMissing = true)
    public CorsConfigurationSource corsConfigurationSource(JwtSecurityProperties properties) {
        if (!properties.cors().enabled()) {
            return request -> null;
        }
        log.debug("Registering CorsConfigurationSource");
        JwtSecurityProperties.Cors cors = properties.cors();
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();

        // No allowed origins, no cross-origin access: browsers get no Access-Control-Allow-Origin
        if (cors.allowedOrigins().isEmpty()) {
            return source;
        }

        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(cors.allowedOrigins());

        config.setAllowedMethods(cors.allowedMethods());

        if (!cors.allowedHeaders().isEmpty()) {
            config.setAllowedHeaders(cors.allowedHeaders());
        } else {
            config.setAllowedHeaders(List.of("*"));
        }

        // Let browser clients read the token that the generator filter writes
        config.setExposedHeaders(List.of(
                properties.generation().headerName(),
                properties.generation().expirationHeaderName()));
        config.setAllowCredentials(cors.allowCredentials());
        config.setMaxAge(cors.maxAge());

        source.registerCorsConfiguration("/**", config);
        return source;
    }

    /**
     * Default JWT Filter configurer
     */
    @Bean
    @ConditionalOnMissingBean(JwtFilterConfigurer.class)
    public JwtFilterConfigurer filterConfigurer(
            TokenProvider<Authentication> tokenProvider,
            @Qualifier("handlerExceptionResolver") HandlerExceptionResolver resolver
    ) {
        log.debug("Registering JwtFilterConfigurer");
        return new JwtFilterConfigurer(tokenProvider)
                .validatorHeaderName(properties.validation().headerName())
                .validatorTokenPrefix(properties.validation().tokenPrefix())
                .generatorTokenHeader(properties.generation().headerName())
                .generatorTokenPrefix(properties.generation().tokenPrefix())
                .generatorExpirationHeader(properties.generation().expirationHeaderName())
                .generatorPaths(properties.generation().paths().toArray(String[]::new))
                .exceptionResolver(resolver);
    }

    /**
     * Default JWT exception handling configurer
     */
    @Bean
    @ConditionalOnMissingBean(JwtExceptionHandlingConfigurer.class)
    public JwtExceptionHandlingConfigurer JwtExceptionHandlingConfigurer(
            AccessDeniedHandler jwtAccessDeniedHandler,
            AuthenticationEntryPoint jwtAuthenticationEntryPoint
    ) {
        log.debug("Registering JwtExceptionHandlingConfigurer");
        return new JwtExceptionHandlingConfigurer()
                .settings(properties.exception())
                .accessDeniedHandler(jwtAccessDeniedHandler)
                .authenticationEntryPoint(jwtAuthenticationEntryPoint);
    }

    /**
     * Default JwtSecurityConfigurer
     */
    @Bean
    @ConditionalOnMissingBean(JwtSecurityConfigurer.class)
    public JwtSecurityConfigurer defaultJwtSecurityConfigurer() {
        return JwtSecurityConfigurer.jwt();
    }
    /**
     * Default JWT Security Filter Chain
     */
    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    @ConditionalOnProperty(prefix = "jwt.security.filter", name = "enabled", havingValue = "true", matchIfMissing = true)
    public SecurityFilterChain jwtSecurityFilterChain(
            HttpSecurity http,
            JwtFilterConfigurer filterConfigurer,
            JwtExceptionHandlingConfigurer exceptionConfigurer,
            JwtSecurityConfigurer jwtSecurityConfigurer,
            @Qualifier("corsConfigurationSource") ObjectProvider<CorsConfigurationSource> corsConfigurationSource
    ) throws Exception {

        log.debug("Registering SecurityFilterChain");
        // Apply JWT configurer
        http.with(jwtSecurityConfigurer, jwt -> {
            jwt.exceptionConfigurer(() -> exceptionConfigurer);
            jwt.filterConfigurer(() -> filterConfigurer);

            if (!properties.filter().validator()) {
                jwt.disableValidator();
            }
            if (!properties.filter().generator()) {
                jwt.disableGenerator();
            }
            if (!properties.filter().exceptionHandler()) {
                jwt.disableExceptionHandler();
            }
        });


        if (properties.cors().enabled()) {
            // Not created when jwt.security.cors.enabled=false, so looked up only when needed
            http.cors(cors -> cors
                    .configurationSource(corsConfigurationSource.getObject()));
        } else {
            http.cors(AbstractHttpConfigurer::disable);
        }

        http.csrf(AbstractHttpConfigurer::disable);

        http.authorizeHttpRequests(auth -> {
            List<String> publicPaths = properties.publicPaths();
            if (!publicPaths.isEmpty()) {
                auth.requestMatchers(publicPaths.toArray(String[]::new)).permitAll();
            }
            auth.anyRequest().authenticated();
        });

        DefaultSecurityFilterChain chain = http.build();
        int order = properties.filter().order();
        return new OrderedSecurityFilterChain(chain, order);
    }


}

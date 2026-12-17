package xyz.catuns.spring.jwt.autoconfigure.annotation;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Imported by {@link EnableJwtSecurity}. Its {@link Marker} bean switches on
 * {@code JwtSecurityAutoConfiguration} and {@code JwtAuthenticationAutoConfiguration}, which run as
 * auto-configurations so that their conditions see the application's own beans and repositories.
 */
@Configuration(proxyBeanMethods = false)
public class JwtSecurityMarkerConfiguration {

    @Bean
    public Marker jwtSecurityMarker() {
        return new Marker();
    }

    /** Present when the application is annotated with {@link EnableJwtSecurity}. */
    public static final class Marker {
    }
}

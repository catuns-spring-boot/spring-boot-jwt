package xyz.catuns.spring.jwt.autoconfigure.annotation;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Imported by {@link EnableJwtSecurity}. Its {@link Marker} bean switches on
 * {@code JwtSecurityAutoConfiguration}, which runs as an auto-configuration so that its conditions
 * see the application's own beans, such as its own {@code SecurityFilterChain}.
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

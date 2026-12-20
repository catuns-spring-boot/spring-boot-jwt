package xyz.catuns.spring.jwt.security.configurer;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Adds to every chain that {@link JwtSecurityConfigurer} configures, such as the login endpoints of
 * {@code jwt-login}. Define one as a bean; {@code JwtSecurityConfigurer.withoutExtensions()} leaves
 * them out of a chain.
 */
@FunctionalInterface
public interface JwtSecurityExtension {

    /**
     * Called from {@link JwtSecurityConfigurer#configure(HttpSecurity)}.
     *
     * @param entryPoint the chain's entry point, for 401 responses
     */
    void configure(HttpSecurity http, AuthenticationEntryPoint entryPoint);
}

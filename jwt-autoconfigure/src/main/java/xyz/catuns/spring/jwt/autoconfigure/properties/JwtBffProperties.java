package xyz.catuns.spring.jwt.autoconfigure.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.util.List;

/**
 * Backend for a single-page application (jwt-bff): OAuth2 login, tokens on the server, a session
 * cookie for the browser.
 *
 * @param enabled               Register the BFF chain when jwt-bff is on the classpath and there are
 *                              spring.security.oauth2.client registrations.
 * @param path                  Base path: GET path/user and POST path/logout.
 * @param publicPaths           Path patterns the default chain lets through without login, such as
 *                              the application's static files and health probes.
 * @param loginSuccessUrl       Where the browser goes after logging in.
 * @param loginFailureUrl       Where the browser goes when logging in fails.
 * @param postLogoutRedirectUri Where the identity provider sends the browser after logout, absolute
 *                              or relative to this application.
 */
@ConfigurationProperties(prefix = "jwt.bff")
public record JwtBffProperties(
        @DefaultValue("true") boolean enabled,
        @DefaultValue("/bff") String path,
        @DefaultValue({"/", "/index.html", "/assets/**", "/static/**", "/favicon.ico", "/actuator/health/**",
                "/error/**"})
        List<String> publicPaths,
        @DefaultValue("/") String loginSuccessUrl,
        @DefaultValue("/?login_error") String loginFailureUrl,
        @DefaultValue("/") String postLogoutRedirectUri) {

    public JwtBffProperties {
        if (path == null || !path.startsWith("/")) {
            throw new IllegalArgumentException("jwt.bff.path must start with '/', was " + path);
        }
        publicPaths = publicPaths == null ? List.of() : List.copyOf(publicPaths);
    }
}

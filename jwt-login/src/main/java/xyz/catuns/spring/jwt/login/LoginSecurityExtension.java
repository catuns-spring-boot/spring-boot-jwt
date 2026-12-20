package xyz.catuns.spring.jwt.login;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.AuthenticationEntryPoint;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.security.configurer.JwtSecurityExtension;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

/**
 * Adds the {@link LoginEndpointFilter} before the bearer token filter of every chain configured by
 * {@code JwtSecurityConfigurer}: the endpoints need no {@code permitAll}.
 */
public final class LoginSecurityExtension implements JwtSecurityExtension {

    private final String basePath;
    private final LoginService login;
    private final ObjectMapper objectMapper;
    private final ProblemResponses problems;

    public LoginSecurityExtension(String basePath, LoginService login, ObjectMapper objectMapper,
                                  ProblemResponses problems) {
        if (basePath == null || !basePath.startsWith("/")) {
            throw new IllegalArgumentException("The login path must start with '/', was " + basePath);
        }
        this.basePath = basePath;
        this.login = login;
        this.objectMapper = objectMapper;
        this.problems = problems;
    }

    @Override
    public void configure(HttpSecurity http, AuthenticationEntryPoint entryPoint) {
        http.addFilterBefore(new LoginEndpointFilter(basePath, login, objectMapper, problems, entryPoint),
                BearerTokenAuthenticationFilter.class);
    }
}

package xyz.catuns.spring.jwt.security.jwks;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Answers {@code GET} on the JWK set path with the public keys, before any authentication. */
public final class JwkSetEndpointFilter extends OncePerRequestFilter {

    private final RequestMatcher matcher;
    private final String body;

    public JwkSetEndpointFilter(JwkSetEndpoint endpoint) {
        this.matcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, endpoint.path());
        this.body = endpoint.jwkSet().toString(true);
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response,
                                    @NonNull FilterChain chain) throws ServletException, IOException {
        if (!matcher.matches(request)) {
            chain.doFilter(request, response);
            return;
        }
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/jwk-set+json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Cache-Control", "public, max-age=300");
        response.getWriter().write(body);
    }
}

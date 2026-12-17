package xyz.catuns.spring.jwt.security.filter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import xyz.catuns.spring.jwt.core.model.JwtToken;
import xyz.catuns.spring.jwt.core.provider.TokenProvider;

import java.io.IOException;
import java.util.Arrays;
import java.util.function.BiConsumer;
import java.util.function.Predicate;

import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.AUTHORIZATION_KEY;
import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.TOKEN_EXPIRATION_KEY;
import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.BEARER_TOKEN_PREFIX;

/**
 * JWT Token Generator Filter
 *
 * Generates JWT token after successful authentication and adds it to response headers.
 * Typically used after authentication filters (e.g., UsernamePasswordAuthenticationFilter).
 */
public class JwtTokenGeneratorFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtTokenGeneratorFilter.class);

    private final TokenProvider<Authentication> tokenProvider;

    /**
     * Set custom header name for JWT token
     * Default: "Authorization"
     */
    private String tokenHeaderName = AUTHORIZATION_KEY;
    /**
     * Set custom header name for token expiration
     * Default: "X-Token-Expiration"
     */
    private String expirationHeaderName = TOKEN_EXPIRATION_KEY;
    /**
     * Set custom token prefix
     * Default: "Bearer "
     */
    private String tokenPrefix = BEARER_TOKEN_PREFIX;
    /**
     * Set custom predicate to determine if request requires token generation
     * Default: authenticated requests to the {@link #setPaths paths}, /login and /auth/** unless set
     */
    private Predicate<HttpServletRequest> requiresGeneration = this::defaultRequiresGeneration;
    /**
     * Set custom token writer to control how token is written to response
     */
    private BiConsumer<HttpServletResponse, JwtToken> tokenWriter = this::defaultTokenWriter;


    public JwtTokenGeneratorFilter(TokenProvider<Authentication> tokenProvider) {
        this.tokenProvider = tokenProvider;
    }


    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();

        if (authentication != null && requiresGeneration.test(request)) {
            try {
                JwtToken jwtToken = tokenProvider.generate(authentication);
                tokenWriter.accept(response, jwtToken);

                if (log.isDebugEnabled()) {
                    log.debug("Generated JWT token for user: {}", authentication.getName());
                }
            } catch (Exception ex) {
                log.error("Failed to generate JWT token", ex);
                // Continue filter chain even if token generation fails
            }
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Paths that get a token by default: the login endpoint and everything under /auth
     */
    public static final String[] DEFAULT_PATHS = {"/login", "/auth/**"};

    private RequestMatcher pathMatcher = pathMatcher(DEFAULT_PATHS);

    /**
     * Set the path patterns, such as {@code /auth/**}, of requests that get a token. Not used when a
     * custom {@link #setRequiresGeneration predicate} is set.
     */
    public void setPaths(String... paths) {
        this.pathMatcher = pathMatcher(paths);
    }

    private static RequestMatcher pathMatcher(String... paths) {
        PathPatternRequestMatcher.Builder builder = PathPatternRequestMatcher.withDefaults();
        return new OrRequestMatcher(Arrays.stream(paths).map(builder::matcher).toArray(RequestMatcher[]::new));
    }

    private boolean defaultRequiresGeneration(HttpServletRequest request) {
        return pathMatcher.matches(request);
    }

    /**
     * Default token writer - writes token to response headers
     */
    private void defaultTokenWriter(HttpServletResponse response, JwtToken jwtToken) {
        String tokenValue = tokenPrefix + jwtToken.value();
        response.setHeader(tokenHeaderName, tokenValue);

        if (jwtToken.expiration() != null) {
            response.setHeader(expirationHeaderName, jwtToken.expiration().toString());
        }
    }

    /**
     * Skip generation if no authentication present
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return SecurityContextHolder.getContext().getAuthentication() == null;
    }

    public void setTokenHeaderName(String tokenHeaderName) {
        this.tokenHeaderName = tokenHeaderName;
    }

    public void setExpirationHeaderName(String expirationHeaderName) {
        this.expirationHeaderName = expirationHeaderName;
    }

    public void setTokenPrefix(String tokenPrefix) {
        this.tokenPrefix = tokenPrefix;
    }

    public void setRequiresGeneration(Predicate<HttpServletRequest> requiresGeneration) {
        this.requiresGeneration = requiresGeneration;
    }

    public void setTokenWriter(BiConsumer<HttpServletResponse, JwtToken> tokenWriter) {
        this.tokenWriter = tokenWriter;
    }
}

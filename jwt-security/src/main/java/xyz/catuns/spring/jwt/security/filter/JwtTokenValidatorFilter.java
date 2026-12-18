package xyz.catuns.spring.jwt.security.filter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.jsonwebtoken.ExpiredJwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import xyz.catuns.spring.jwt.core.provider.TokenProvider;
import xyz.catuns.spring.jwt.core.exception.JwtSecurityException;
import xyz.catuns.spring.jwt.security.exception.TokenExpiredException;

import java.io.IOException;
import java.util.function.Predicate;

import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.AUTHORIZATION_KEY;
import static xyz.catuns.spring.jwt.security.configurer.JwtFilterConfigurer.BEARER_TOKEN_PREFIX;

public class JwtTokenValidatorFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtTokenValidatorFilter.class);

    private final TokenProvider<Authentication> tokenProvider;

    /**
     *
     *  Set custom header name for JWT token
     *  Default: "Authorization"
     */
    private String headerName = AUTHORIZATION_KEY;
    /**
     *
     *  Set custom token prefix
     *  Default: "Bearer "
     */
    private String tokenPrefix = BEARER_TOKEN_PREFIX;
    /**
     *
     *  Set custom predicate to determine if request requires validation
     *  Default: validates all requests with JWT token present
     */
    private Predicate<HttpServletRequest> requiresValidation = this::defaultRequiresValidation;

    public JwtTokenValidatorFilter(TokenProvider<Authentication> tokenProvider) {
        this.tokenProvider = tokenProvider;
    }


    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        if (!requiresValidation.test(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            String token = extractToken(request);

            if (token != null) {
                Authentication authentication = tokenProvider.validate(token);
                SecurityContextHolder.getContext().setAuthentication(authentication);

                if (log.isDebugEnabled()) {
                    log.debug("Set authentication for user: {}", authentication.getName());
                }
            }
        } catch (ExpiredJwtException exception) {
            log.debug("Jwt expired {}", exception.toString());
            throw new TokenExpiredException(exception);
        } catch (Exception exception) {
            throw new JwtSecurityException(exception);
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Extract JWT token from request header
     *
     * @param request HTTP request
     * @return JWT token without prefix, or null if not present or if the header carries another
     * scheme (such as {@code Basic}), which is left to the filters that handle it
     */
    protected String extractToken(HttpServletRequest request) {
        String header = request.getHeader(headerName);

        if (!StringUtils.hasText(header)) {
            return null;
        }

        if (header.regionMatches(true, 0, tokenPrefix, 0, tokenPrefix.length())) {
            return header.substring(tokenPrefix.length()).trim();
        }

        return null;
    }

    /**
     * Default logic to determine if request requires validation
     * Only validate if JWT token is present in header
     */
    private boolean defaultRequiresValidation(HttpServletRequest request) {
        String header = request.getHeader(headerName);
        return StringUtils.hasText(header);
    }

    /**
     * Skip validation if authentication already exists (e.g., from another filter)
     */
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return SecurityContextHolder.getContext().getAuthentication() != null;
    }

    public void setHeaderName(String headerName) {
        this.headerName = headerName;
    }

    public void setTokenPrefix(String tokenPrefix) {
        this.tokenPrefix = tokenPrefix;
    }

    public void setRequiresValidation(Predicate<HttpServletRequest> requiresValidation) {
        this.requiresValidation = requiresValidation;
    }
}

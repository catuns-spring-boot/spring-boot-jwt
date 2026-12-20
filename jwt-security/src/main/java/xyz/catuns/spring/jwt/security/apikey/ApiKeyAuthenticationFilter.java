package xyz.catuns.spring.jwt.security.apikey;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Authenticates a request by the API key in its header. It runs after the bearer token filter: a
 * request already authenticated by a token is left as it is. A request without the header passes
 * through; one with an invalid key gets the entry point's 401.
 */
public final class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    private final String headerName;
    private final AuthenticationManager authenticationManager;
    private final AuthenticationEntryPoint entryPoint;
    private SecurityContextHolderStrategy contextHolder = SecurityContextHolder.getContextHolderStrategy();

    public ApiKeyAuthenticationFilter(String headerName, AuthenticationManager authenticationManager,
                                      AuthenticationEntryPoint entryPoint) {
        this.headerName = headerName;
        this.authenticationManager = authenticationManager;
        this.entryPoint = entryPoint;
    }

    public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy contextHolder) {
        this.contextHolder = contextHolder;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String key = request.getHeader(headerName);
        if (key == null || key.isBlank() || isAuthenticated()) {
            chain.doFilter(request, response);
            return;
        }
        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(ApiKeyAuthenticationToken.unauthenticated(key.strip()));
        } catch (AuthenticationException ex) {
            contextHolder.clearContext();
            entryPoint.commence(request, response, ex);
            return;
        }
        SecurityContext context = contextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        contextHolder.setContext(context);
        chain.doFilter(request, response);
    }

    private boolean isAuthenticated() {
        Authentication current = contextHolder.getContext().getAuthentication();
        return current != null && current.isAuthenticated() && !(current instanceof AnonymousAuthenticationToken);
    }
}

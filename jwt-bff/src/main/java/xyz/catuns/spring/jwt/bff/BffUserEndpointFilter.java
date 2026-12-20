package xyz.catuns.spring.jwt.bff;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code GET <path>/user}: who is logged in, for the single-page application, or 401. Only the
 * name, a few profile claims and the authorities: never the tokens, which stay on the server.
 */
public final class BffUserEndpointFilter extends OncePerRequestFilter {

    /** The profile claims shown, when the user has them. */
    public static final List<String> PROFILE_CLAIMS =
            List.of("sub", "name", "preferred_username", "given_name", "family_name", "email", "picture");

    private final String userPath;
    private final ObjectMapper objectMapper;
    private final BffProblems problems;
    private SecurityContextHolderStrategy contextHolder = SecurityContextHolder.getContextHolderStrategy();

    public BffUserEndpointFilter(String userPath, ObjectMapper objectMapper, BffProblems problems) {
        this.userPath = userPath;
        this.objectMapper = objectMapper;
        this.problems = problems;
    }

    public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy contextHolder) {
        this.contextHolder = contextHolder;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (!"GET".equals(request.getMethod()) || !path.equals(userPath)) {
            chain.doFilter(request, response);
            return;
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        Authentication authentication = contextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            problems.unauthorized(request, response, null);
            return;
        }
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("name", authentication.getName());
        if (authentication instanceof OAuth2AuthenticationToken oauth2) {
            user.put("registration", oauth2.getAuthorizedClientRegistrationId());
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        Object principal = authentication.getPrincipal();
        Map<String, Object> attributes = principal instanceof OidcUser oidc ? oidc.getClaims()
                : principal instanceof OAuth2User oauth2User ? oauth2User.getAttributes() : Map.of();
        for (String claim : PROFILE_CLAIMS) {
            if (attributes.get(claim) != null) {
                claims.put(claim, attributes.get(claim));
            }
        }
        user.put("claims", claims);
        user.put("authorities", authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .filter(name -> !name.startsWith("FACTOR_")).sorted().toList());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), user);
    }
}

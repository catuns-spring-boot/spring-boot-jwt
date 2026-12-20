package xyz.catuns.spring.jwt.login;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

import java.io.IOException;

/**
 * The login endpoints, {@code POST} with a JSON body, under a base path such as {@code /auth}:
 * <ul>
 *     <li>{@code /token} with {@code username} and {@code password}: tokens, as an OAuth2 token
 *     response</li>
 *     <li>{@code /refresh} with {@code refresh_token}: new tokens</li>
 *     <li>{@code /logout} with {@code refresh_token}, and the access token as bearer if any: 204</li>
 * </ul>
 * Any rejected credential gets the entry point's 401, which does not say why; a body that is not
 * JSON with the right members gets 400. The responses are never cached.
 */
public final class LoginEndpointFilter extends OncePerRequestFilter {

    private final String tokenPath;
    private final String refreshPath;
    private final String logoutPath;
    private final LoginService login;
    private final ObjectMapper objectMapper;
    private final ProblemResponses problems;
    private final AuthenticationEntryPoint entryPoint;

    public LoginEndpointFilter(String basePath, LoginService login, ObjectMapper objectMapper,
                               ProblemResponses problems, AuthenticationEntryPoint entryPoint) {
        String base = basePath.endsWith("/") ? basePath.substring(0, basePath.length() - 1) : basePath;
        this.tokenPath = base + "/token";
        this.refreshPath = base + "/refresh";
        this.logoutPath = base + "/logout";
        this.login = login;
        this.objectMapper = objectMapper;
        this.problems = problems;
        this.entryPoint = entryPoint;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (!path.equals(tokenPath) && !path.equals(refreshPath) && !path.equals(logoutPath)) {
            chain.doFilter(request, response);
            return;
        }
        if (!"POST".equals(request.getMethod())) {
            response.setHeader(HttpHeaders.ALLOW, "POST");
            problems.write(request, response, HttpStatus.METHOD_NOT_ALLOWED, "Use POST", null, null);
            return;
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setHeader(HttpHeaders.PRAGMA, "no-cache");
        JsonNode body;
        try {
            body = objectMapper.readTree(request.getInputStream());
        } catch (JacksonException ex) {
            badRequest(request, response);
            return;
        }
        try {
            if (path.equals(tokenPath)) {
                String username = text(body, "username");
                String password = text(body, "password");
                if (username == null || password == null) {
                    badRequest(request, response);
                    return;
                }
                write(response, login.login(username, password));
            } else if (path.equals(refreshPath)) {
                String refreshToken = text(body, "refresh_token");
                if (refreshToken == null) {
                    badRequest(request, response);
                    return;
                }
                write(response, login.refresh(refreshToken));
            } else {
                login.logout(text(body, "refresh_token"), bearer(request));
                response.setStatus(HttpStatus.NO_CONTENT.value());
            }
        } catch (AuthenticationException ex) {
            entryPoint.commence(request, response, ex);
        }
    }

    private void write(HttpServletResponse response, TokenResponse tokens) throws IOException {
        response.setStatus(HttpStatus.OK.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), tokens.toJson());
    }

    private void badRequest(HttpServletRequest request, HttpServletResponse response) throws IOException {
        problems.write(request, response, HttpStatus.BAD_REQUEST,
                "The body must be JSON with username and password, or refresh_token", null, "invalid_request");
    }

    private static String text(JsonNode body, String member) {
        if (body == null || !body.isObject()) {
            return null;
        }
        JsonNode value = body.get(member);
        return value != null && value.isString() && !value.asString().isBlank() ? value.asString() : null;
    }

    private static String bearer(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        return header != null && header.regionMatches(true, 0, "Bearer ", 0, 7) ? header.substring(7).strip() : null;
    }
}

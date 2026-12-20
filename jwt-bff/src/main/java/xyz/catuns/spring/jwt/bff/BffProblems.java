package xyz.catuns.spring.jwt.bff;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.csrf.CsrfException;
import xyz.catuns.spring.jwt.security.problem.ProblemResponses;

import java.io.IOException;

/**
 * 401 and 403 problem details for a single-page application: never a redirect to the login page,
 * which an XHR would follow silently. The application sends the browser to
 * {@code /oauth2/authorization/<registration>} itself. No {@code WWW-Authenticate}: the session is a
 * cookie, not a bearer token.
 */
public final class BffProblems {

    private final ProblemResponses problems;

    public BffProblems(ProblemResponses problems) {
        this.problems = problems;
    }

    public AuthenticationEntryPoint entryPoint() {
        return (request, response, exception) -> unauthorized(request, response, exception);
    }

    public AccessDeniedHandler accessDeniedHandler() {
        return (request, response, exception) -> problems.write(request, response, HttpStatus.FORBIDDEN,
                exception instanceof CsrfException ? "The CSRF token is missing or invalid"
                        : "Access to this resource is denied", exception.getMessage(),
                exception instanceof CsrfException ? "invalid_csrf_token" : null);
    }

    void unauthorized(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        problems.write(request, response, HttpStatus.UNAUTHORIZED, "Log in to access this resource",
                exception == null ? null : exception.getMessage(), "login_required");
    }
}

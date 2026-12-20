package xyz.catuns.spring.jwt.security.problem;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.io.IOException;

/**
 * 401 with a {@code WWW-Authenticate: Bearer} header (RFC 6750, as Spring Security's
 * {@link BearerTokenAuthenticationEntryPoint} writes it) and a problem details body.
 */
public final class ProblemAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final BearerTokenAuthenticationEntryPoint bearer = new BearerTokenAuthenticationEntryPoint();
    private final ProblemResponses problems;

    public ProblemAuthenticationEntryPoint(ProblemResponses problems) {
        this.problems = problems;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException exception) throws IOException {
        bearer.commence(request, response, exception);
        String errorCode = null;
        String detail = "Full authentication is required to access this resource";
        if (exception instanceof OAuth2AuthenticationException oauth2) {
            errorCode = oauth2.getError().getErrorCode();
            detail = "The credentials are invalid";
        } else if (!(exception instanceof InsufficientAuthenticationException)) {
            // Any rejected credential, a disabled account's included: the same detail, so it says nothing more
            detail = "The credentials are invalid";
        }
        problems.write(request, response, HttpStatus.UNAUTHORIZED, detail, exception.getMessage(), errorCode);
    }
}

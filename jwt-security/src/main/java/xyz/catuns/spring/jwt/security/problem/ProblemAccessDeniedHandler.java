package xyz.catuns.spring.jwt.security.problem;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandler;

import java.io.IOException;

/**
 * 403 with a problem details body. For bearer token requests the {@code WWW-Authenticate} header
 * says {@code insufficient_scope}, as Spring Security's {@link BearerTokenAccessDeniedHandler} writes it.
 */
public final class ProblemAccessDeniedHandler implements AccessDeniedHandler {

    private final BearerTokenAccessDeniedHandler bearer = new BearerTokenAccessDeniedHandler();
    private final ProblemResponses problems;

    public ProblemAccessDeniedHandler(ProblemResponses problems) {
        this.problems = problems;
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException exception) throws IOException {
        bearer.handle(request, response, exception);
        String errorCode = response.getHeader("WWW-Authenticate") == null ? null : "insufficient_scope";
        problems.write(request, response, HttpStatus.FORBIDDEN, "Access to this resource is denied",
                exception.getMessage(), errorCode);
    }
}

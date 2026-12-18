package xyz.catuns.spring.jwt.security.problem;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.io.IOException;

/**
 * Answers authentication and authorization failures thrown from controllers (a login endpoint's
 * bad credentials, a {@code @PreAuthorize} denial) like the filter chain does: 401 or 403 problem
 * details. Registered ahead of catch-all {@code @ExceptionHandler(Exception.class)} handlers, which
 * would turn them into 500.
 */
@RestControllerAdvice
public class SecurityExceptionAdvice {

    private final AuthenticationEntryPoint entryPoint;
    private final AccessDeniedHandler accessDeniedHandler;
    private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

    public SecurityExceptionAdvice(AuthenticationEntryPoint entryPoint, AccessDeniedHandler accessDeniedHandler) {
        this.entryPoint = entryPoint;
        this.accessDeniedHandler = accessDeniedHandler;
    }

    @ExceptionHandler(AuthenticationException.class)
    public void authenticationFailed(AuthenticationException exception, HttpServletRequest request,
                                     HttpServletResponse response) throws IOException, ServletException {
        entryPoint.commence(request, response, exception);
    }

    @ExceptionHandler(AccessDeniedException.class)
    public void accessDenied(AccessDeniedException exception, HttpServletRequest request,
                             HttpServletResponse response) throws IOException, ServletException {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || trustResolver.isAnonymous(authentication)) {
            entryPoint.commence(request, response, new InsufficientAuthenticationException(
                    "Full authentication is required to access this resource", exception));
        } else {
            accessDeniedHandler.handle(request, response, exception);
        }
    }
}

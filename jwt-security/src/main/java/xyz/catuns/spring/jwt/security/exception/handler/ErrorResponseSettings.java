package xyz.catuns.spring.jwt.security.exception.handler;

/**
 * What the JSON 401 and 403 responses of {@link JwtAuthenticationEntryPoint} and
 * {@link JwtAccessDeniedHandler} include. {@code jwt.security.exception.*} implements it.
 *
 * @since 2.0.0
 */
public interface ErrorResponseSettings {

    /** Message, path, no stack trace. */
    ErrorResponseSettings DEFAULTS = of(true, false, true);

    /** Include the exception message. */
    boolean includeMessage();

    /** Include the stack trace (development only). */
    boolean includeStackTrace();

    /** Include the request path. */
    boolean includePath();

    static ErrorResponseSettings of(boolean includeMessage, boolean includeStackTrace, boolean includePath) {
        record Settings(boolean includeMessage, boolean includeStackTrace, boolean includePath)
                implements ErrorResponseSettings {
        }
        return new Settings(includeMessage, includeStackTrace, includePath);
    }
}

package xyz.catuns.spring.jwt.security.problem;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Writes RFC 9457 problem details ({@code application/problem+json}) for authentication and
 * authorization failures. The body has {@code type}, {@code title}, {@code status}, {@code detail},
 * {@code instance} (the request path) and, for bearer token errors, the OAuth2 {@code error} code.
 */
public final class ProblemResponses {

    private final ObjectMapper objectMapper;
    private final boolean includeMessage;

    /**
     * @param includeMessage whether {@code detail} shows the exception's message; off, it is a fixed
     *                       text that says nothing about why the credential was rejected
     */
    public ProblemResponses(ObjectMapper objectMapper, boolean includeMessage) {
        this.objectMapper = objectMapper;
        this.includeMessage = includeMessage;
    }

    /**
     * Writes a problem detail, unless the response is committed.
     *
     * @param genericDetail the detail shown unless messages are included
     * @param message       the exception's message, shown when they are
     * @param errorCode     the {@code error} member, such as {@code invalid_token}; {@code null} for none
     */
    public void write(HttpServletRequest request, HttpServletResponse response, HttpStatus status,
               String genericDetail, String message, String errorCode) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "about:blank");
        body.put("title", status.getReasonPhrase());
        body.put("status", status.value());
        body.put("detail", includeMessage && message != null && !message.isBlank() ? message : genericDetail);
        body.put("instance", request.getRequestURI());
        if (errorCode != null) {
            body.put("error", errorCode);
        }
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), body);
    }
}

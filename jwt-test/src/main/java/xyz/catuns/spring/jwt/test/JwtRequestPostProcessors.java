package xyz.catuns.spring.jwt.test;

import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * MockMvc requests with credentials, as clients send them:
 * {@code get("/api/orders").with(bearer(tokens.user("alice")))}.
 */
public final class JwtRequestPostProcessors {

    /** The header the library reads API keys from by default. */
    public static final String API_KEY_HEADER = "X-API-Key";

    private JwtRequestPostProcessors() {
    }

    /** {@code Authorization: Bearer <token>}. */
    public static RequestPostProcessor bearer(String token) {
        return request -> {
            request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
            return request;
        };
    }

    /** The API key in {@code X-API-Key}. */
    public static RequestPostProcessor apiKey(String key) {
        return apiKey(API_KEY_HEADER, key);
    }

    /** The API key in a header of its own. */
    public static RequestPostProcessor apiKey(String headerName, String key) {
        return request -> {
            request.addHeader(headerName, key);
            return request;
        };
    }
}

package xyz.catuns.spring.jwt.client;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;

/**
 * Sends a service token as the bearer token of each request, unless the request already has an
 * {@code Authorization} header.
 */
public final class ServiceTokenInterceptor implements ClientHttpRequestInterceptor {

    private final ServiceTokenProvider tokens;

    public ServiceTokenInterceptor(ServiceTokenProvider tokens) {
        if (tokens == null) {
            throw new IllegalArgumentException("A ServiceTokenProvider is required");
        }
        this.tokens = tokens;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        if (!request.getHeaders().containsHeader(HttpHeaders.AUTHORIZATION)) {
            request.getHeaders().setBearerAuth(tokens.token().value());
        }
        return execution.execute(request, body);
    }

    /** The tokens this interceptor sends. */
    public ServiceTokenProvider tokens() {
        return tokens;
    }
}

package xyz.catuns.spring.jwt.client;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;

/** Sends an API key in a header of each request, unless the request already has that header. */
public final class ApiKeyInterceptor implements ClientHttpRequestInterceptor {

    /** The default header, as the called service reads it. */
    public static final String DEFAULT_HEADER_NAME = "X-API-Key";

    private final String headerName;
    private final String apiKey;

    public ApiKeyInterceptor(String apiKey) {
        this(DEFAULT_HEADER_NAME, apiKey);
    }

    public ApiKeyInterceptor(String headerName, String apiKey) {
        if (headerName == null || headerName.isBlank()) {
            throw new IllegalArgumentException("An API key needs a header name");
        }
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("api-key is required");
        }
        this.headerName = headerName;
        this.apiKey = apiKey;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        if (!request.getHeaders().containsHeader(headerName)) {
            request.getHeaders().set(headerName, apiKey);
        }
        return execution.execute(request, body);
    }

    @Override
    public String toString() {
        return "ApiKeyInterceptor[headerName=" + headerName + ", apiKey=******]";
    }
}

package xyz.catuns.spring.jwt.login;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What a login or refresh returns, as an OAuth2 token response (RFC 6749, section 5.1).
 *
 * @param accessToken  the access token
 * @param expiresIn    seconds until it expires
 * @param refreshToken the refresh token for the next refresh
 */
public record TokenResponse(String accessToken, long expiresIn, String refreshToken) {

    /** The JSON members. */
    public Map<String, Object> toJson() {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("access_token", accessToken);
        json.put("token_type", "Bearer");
        json.put("expires_in", expiresIn);
        json.put("refresh_token", refreshToken);
        return json;
    }

    @Override
    public String toString() {
        return "TokenResponse[accessToken=******, expiresIn=" + expiresIn + ", refreshToken=******]";
    }
}

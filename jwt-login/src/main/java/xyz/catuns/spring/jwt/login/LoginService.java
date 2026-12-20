package xyz.catuns.spring.jwt.login;

import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsChecker;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import xyz.catuns.spring.jwt.core.token.JwtToken;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;
import xyz.catuns.spring.jwt.security.event.AuthenticationEvents;
import xyz.catuns.spring.jwt.security.event.AuthenticationFailureReason;

import java.time.Duration;

/**
 * Login, refresh and logout for this service's own users.
 * <ul>
 *     <li>Login checks the username and password with the {@link UserDetailsService} and the
 *     account's status, and returns an access token and the first refresh token of a new family.</li>
 *     <li>Refresh uses the refresh token, loads the account again (a disabled or deleted account
 *     cannot refresh, and changed authorities apply) and returns new tokens.</li>
 *     <li>Logout revokes the refresh token's family and the access token, by its {@code jti}.</li>
 * </ul>
 * Every failure is the same {@link AuthenticationException} to the caller; events say why.
 */
public final class LoginService {

    private final AuthenticationManager passwords;
    private final UserDetailsService users;
    private final UserDetailsChecker accountChecks;
    private final TokenIssuer tokens;
    private final RefreshTokens refreshTokens;
    private final RevokedTokenStore revokedTokens;
    private final JwtDecoder ownTokens;
    private final AuthenticationEvents events;

    /**
     * @param passwords     checks usernames and passwords, such as a {@code DaoAuthenticationProvider}
     * @param users         loads accounts again at refresh
     * @param accountChecks rejects disabled, locked and expired accounts at refresh
     * @param tokens        issues the access tokens
     * @param refreshTokens issues and rotates the refresh tokens
     * @param revokedTokens access tokens revoked at logout
     * @param ownTokens     decodes this service's access tokens at logout
     * @param events        publishes successes and failures; {@code null} for none
     */
    public LoginService(AuthenticationManager passwords, UserDetailsService users, UserDetailsChecker accountChecks,
                        TokenIssuer tokens, RefreshTokens refreshTokens, RevokedTokenStore revokedTokens,
                        JwtDecoder ownTokens, AuthenticationEvents events) {
        this.passwords = passwords;
        this.users = users;
        this.accountChecks = accountChecks;
        this.tokens = tokens;
        this.refreshTokens = refreshTokens;
        this.revokedTokens = revokedTokens;
        this.ownTokens = ownTokens;
        this.events = events;
    }

    /** Logs in with a username and password. */
    public TokenResponse login(String username, String password) {
        Authentication authentication;
        try {
            authentication = passwords.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(username, password));
        } catch (AuthenticationException ex) {
            fail(AuthenticationEvents.PASSWORD, ex instanceof AccountStatusException
                    ? AuthenticationFailureReason.ACCOUNT_UNAVAILABLE : AuthenticationFailureReason.INVALID_CREDENTIALS, ex);
            throw ex;
        }
        TokenResponse response = respond(authentication, refreshTokens.issue(authentication.getName()));
        if (events != null) {
            events.success(authentication, AuthenticationEvents.PASSWORD);
        }
        return response;
    }

    /** Uses a refresh token for new tokens. */
    public TokenResponse refresh(String refreshToken) {
        RefreshToken used;
        try {
            used = refreshTokens.use(refreshToken);
        } catch (InvalidRefreshTokenException ex) {
            fail(AuthenticationEvents.REFRESH_TOKEN, ex.isReused()
                    ? AuthenticationFailureReason.REFRESH_TOKEN_REUSED : AuthenticationFailureReason.INVALID_REFRESH_TOKEN, ex);
            throw ex;
        }
        UserDetails user;
        try {
            user = users.loadUserByUsername(used.username());
            accountChecks.check(user);
        } catch (UsernameNotFoundException | AccountStatusException ex) {
            refreshTokens.revokeFamily(used.familyId());
            InvalidRefreshTokenException invalid = new InvalidRefreshTokenException("Invalid refresh token", false);
            fail(AuthenticationEvents.REFRESH_TOKEN, ex instanceof AccountStatusException
                    ? AuthenticationFailureReason.ACCOUNT_UNAVAILABLE : AuthenticationFailureReason.INVALID_REFRESH_TOKEN, invalid);
            throw invalid;
        }
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated(
                user.getUsername(), null, user.getAuthorities());
        TokenResponse response = respond(authentication, refreshTokens.issueInFamily(used.username(), used.familyId()));
        if (events != null) {
            events.success(authentication, AuthenticationEvents.REFRESH_TOKEN);
        }
        return response;
    }

    /**
     * Logs out: revokes the refresh token's family and the access token. Either may be
     * {@code null}; unknown or invalid ones are ignored, so logging out twice is no error.
     */
    public void logout(String refreshToken, String accessToken) {
        refreshTokens.revoke(refreshToken);
        if (accessToken == null || accessToken.isBlank()) {
            return;
        }
        try {
            Jwt jwt = ownTokens.decode(accessToken);
            if (jwt.getId() != null && jwt.getExpiresAt() != null) {
                revokedTokens.revoke(jwt.getId(), jwt.getExpiresAt());
            }
        } catch (JwtException invalid) {
            // Not a valid token of this service: nothing to revoke
        }
    }

    private TokenResponse respond(Authentication authentication, RefreshTokens.Issued refresh) {
        JwtToken access = tokens.issue(authentication);
        long expiresIn = Duration.between(access.issuedAt(), access.expiresAt()).toSeconds();
        return new TokenResponse(access.value(), expiresIn, refresh.value());
    }

    private void fail(String method, AuthenticationFailureReason reason, AuthenticationException ex) {
        if (events != null) {
            events.failure(method, reason, ex);
        }
    }
}

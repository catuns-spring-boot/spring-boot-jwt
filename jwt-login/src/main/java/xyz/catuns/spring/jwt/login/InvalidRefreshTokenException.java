package xyz.catuns.spring.jwt.login;

import org.springframework.security.core.AuthenticationException;

/** A refresh token that cannot be used; {@link #isReused()} when it had been used already. */
public final class InvalidRefreshTokenException extends AuthenticationException {

    private final boolean reused;

    public InvalidRefreshTokenException(String message, boolean reused) {
        super(message);
        this.reused = reused;
    }

    /** Whether the token had been used before: its family is revoked. */
    public boolean isReused() {
        return reused;
    }
}

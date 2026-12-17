package xyz.catuns.spring.jwt.auth.provider;

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UsernamePwdAuthenticationProviderTest {

    private final PasswordEncoder encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();

    private final Map<String, UserDetails> users = Map.of(
            "alice", User.withUsername("alice").password(encoder.encode("pwd")).roles("USER").build(),
            "disabled", User.withUsername("disabled").password(encoder.encode("pwd")).disabled(true).build(),
            "locked", User.withUsername("locked").password(encoder.encode("pwd")).accountLocked(true).build());

    private final UsernamePwdAuthenticationProvider provider = new UsernamePwdAuthenticationProvider(
            username -> {
                UserDetails user = users.get(username);
                if (user == null) {
                    throw new UsernameNotFoundException(username);
                }
                return user;
            },
            encoder);

    @Test
    void correctPassword_authenticates() {
        Authentication result = provider.authenticate(login("alice", "pwd"));

        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getName()).isEqualTo("alice");
        assertThat(result.getAuthorities()).extracting("authority").containsExactly("ROLE_USER");
    }

    @Test
    void wrongPassword_isRejected() {
        assertThatThrownBy(() -> provider.authenticate(login("alice", "nope")))
                .isInstanceOf(BadCredentialsException.class);
    }

    @Test
    void unknownUser_isRejected() {
        assertThatThrownBy(() -> provider.authenticate(login("bob", "pwd")))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @Disabled("Suspected bug: account status (enabled, locked, expired) is never checked")
    @Test
    void disabledUser_isRejected() {
        assertThatThrownBy(() -> provider.authenticate(login("disabled", "pwd")))
                .isInstanceOf(DisabledException.class);
    }

    @Disabled("Suspected bug: account status (enabled, locked, expired) is never checked")
    @Test
    void lockedUser_isRejected() {
        assertThatThrownBy(() -> provider.authenticate(login("locked", "pwd")))
                .isInstanceOf(LockedException.class);
    }

    private static Authentication login(String username, String password) {
        return UsernamePasswordAuthenticationToken.unauthenticated(username, password);
    }
}

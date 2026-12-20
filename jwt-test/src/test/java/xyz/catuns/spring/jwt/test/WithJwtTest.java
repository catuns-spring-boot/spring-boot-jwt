package xyz.catuns.spring.jwt.test;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringJUnitConfig(WithJwtTest.Config.class)
class WithJwtTest {

    static class Refunds {
        @PreAuthorize("hasRole('ADMIN') and hasAuthority('SCOPE_orders.write')")
        String refund() {
            return "refunded by " + SecurityContextHolder.getContext().getAuthentication().getName();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableMethodSecurity
    static class Config {
        @Bean
        Refunds refunds() {
            return new Refunds();
        }
    }

    @Autowired
    Refunds refunds;

    @Test
    @WithJwt(value = "alice", authorities = "ROLE_ADMIN", scopes = "orders.write")
    void allowed() {
        assertThat(refunds.refund()).isEqualTo("refunded by alice");
    }

    @Test
    @WithJwt(value = "bob", scopes = "orders.write")
    void denied() {
        assertThatThrownBy(refunds::refund).isInstanceOf(AccessDeniedException.class);
    }

    @Test
    @WithJwt(value = "carol", authorities = "ROLE_USER", scopes = {"a", "b"}, audiences = "https://orders.internal")
    void theTokenHasTheClaims() {
        JwtAuthenticationToken authentication =
                (JwtAuthenticationToken) SecurityContextHolder.getContext().getAuthentication();
        assertThat(authentication.getToken().getSubject()).isEqualTo("carol");
        assertThat(authentication.getToken().getClaimAsString("scope")).isEqualTo("a b");
        assertThat(authentication.getToken().getAudience()).containsExactly("https://orders.internal");
        assertThat(authentication.getToken().getClaimAsStringList("authorities")).containsExactly("ROLE_USER");
        assertThat(authentication.getAuthorities()).extracting(Object::toString)
                .containsExactly("ROLE_USER", "SCOPE_a", "SCOPE_b");
    }
}

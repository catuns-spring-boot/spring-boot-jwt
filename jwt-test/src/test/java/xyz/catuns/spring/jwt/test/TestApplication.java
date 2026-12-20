package xyz.catuns.spring.jwt.test;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;

/** An application, as one using the library would be, for the tests of this module. */
@SpringBootApplication
@EnableJwtSecurity
public class TestApplication {

    @RestController
    static class Endpoints {
        @GetMapping("/api/who")
        String who(Authentication authentication) {
            return authentication.getName() + " " + String.join(",", AuthorityUtils.authorityListToSet(
                    authentication.getAuthorities()).stream().filter(a -> !a.startsWith("FACTOR_")).sorted().toList());
        }
    }
}

package xyz.catuns.spring.jwt.autoconfigure;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;

import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.stream.Collectors;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.bearer;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;

/** MIGRATION.md, step 6: a 2.0 service accepts the tokens of a 1.x service with the configuration it shows. */
class LegacyTokenTest {

    static final String LEGACY = "https://legacy.example.com";

    /** As MIGRATION.md shows it. */
    static final String YAML = """
            jwt:
              issuer: https://orders.example.com
              trust:
                issuers:
                  - issuer: https://legacy.example.com
                    secret: ${LEGACY_JWT_SECRET}
                    audiences: []
                    authorities: { preset: authorities }
            """;

    @Configuration(proxyBeanMethods = false)
    @EnableJwtSecurity
    @Import(Me.class)
    static class App {
    }

    @RestController
    static class Me {
        @GetMapping("/api/me")
        String me(Authentication authentication) {
            return authentication.getName() + " " + authentication.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority).filter(name -> !name.startsWith("FACTOR_"))
                    .sorted().collect(Collectors.joining(","));
        }
    }

    /** What 1.x's AuthTokenProvider issued: jjwt picks HS256, HS384 or HS512 by the secret's length. */
    static String legacyToken(String secret, JWSAlgorithm algorithm) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(LEGACY).subject("alice").claim("user", "alice")
                .claim("authorities", "ROLE_ADMIN,ROLE_USER").issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 60_000)).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader(algorithm), claims);
        jwt.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));
        return jwt.serialize();
    }

    @ParameterizedTest
    @CsvSource({"32, HS256", "48, HS384", "64, HS512"})
    void legacyTokens_areAccepted(int length, String algorithm) {
        String secret = "s".repeat(length);
        new WebApplicationContextRunner().withConfiguration(JwtSecurityTest.RUNNER_CONFIGURATIONS)
                .withUserConfiguration(App.class)
                .withPropertyValues("LEGACY_JWT_SECRET=" + secret)
                .withInitializer(context -> {
                    try {
                        new YamlPropertySourceLoader().load("migration", new ByteArrayResource(YAML.getBytes()))
                                .forEach(context.getEnvironment().getPropertySources()::addLast);
                    } catch (Exception ex) {
                        throw new IllegalStateException(ex);
                    }
                })
                .run(context -> mockMvc(context).perform(get("/api/me")
                                .header("Authorization", bearer(legacyToken(secret, JWSAlgorithm.parse(algorithm)))))
                        .andExpect(status().isOk())
                        .andExpect(content().string("alice ROLE_ADMIN,ROLE_USER")));
    }
}

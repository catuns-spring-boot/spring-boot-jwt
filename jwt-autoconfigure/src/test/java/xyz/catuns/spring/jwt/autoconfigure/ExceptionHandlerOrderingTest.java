package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import xyz.catuns.spring.base.exception.handler.ExceptionHandlerSettings;
import xyz.catuns.spring.base.exception.handler.GlobalExceptionHandler;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.bearer;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.mockMvc;
import static xyz.catuns.spring.jwt.autoconfigure.JwtSecurityTest.token;

/**
 * spring-boot-base's catch-all {@link GlobalExceptionHandler} (2.0.0, the Boot 4 line) next to this
 * library, as an application that uses both gets them. Security failures must stay 401 and 403.
 */
class ExceptionHandlerOrderingTest {

    /** Production settings: no stack traces, messages or causes in 500 responses. */
    record Settings() implements ExceptionHandlerSettings {
        public boolean includeStackTrace() { return false; }
        public boolean includeMessage() { return false; }
        public boolean includeCause() { return false; }
        public boolean includeBindingErrors() { return true; }
        public boolean logExceptions() { return false; }
    }

    @RestController
    static class Failing {
        @GetMapping("/api/ordering/login-failure")
        void loginFailure() {
            throw new BadCredentialsException("bad credentials");
        }

        @GetMapping("/api/ordering/denied")
        void denied() {
            throw new AccessDeniedException("denied");
        }

        @GetMapping("/api/ordering/boom")
        void boom() {
            throw new IllegalStateException("boom");
        }
    }

    /** Registered before the JWT configuration, so registration order cannot be what makes it pass. */
    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withBean("globalExceptionHandler", GlobalExceptionHandler.class,
                    () -> new GlobalExceptionHandler(new Settings()))
            .withConfiguration(JwtSecurityTest.RUNNER_CONFIGURATIONS)
            .withPropertyValues(JwtSecurityTest.PROPERTIES)
            .withUserConfiguration(JwtSecurityTest.App.class, Failing.class);

    @Test
    void invalidToken_staysUnauthorized() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello").header("Authorization", bearer("garbage")))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void missingToken_staysUnauthorized() {
        runner.run(context -> mockMvc(context).perform(get("/api/hello"))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void authenticationExceptionFromController_isUnauthorized() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/ordering/login-failure").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isUnauthorized()));
    }

    @Test
    void accessDeniedFromController_isForbidden() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/ordering/denied").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isForbidden()));
    }

    @Test
    void otherExceptions_stillReachTheCatchAll() {
        runner.run(context -> mockMvc(context)
                .perform(get("/api/ordering/boom").header("Authorization", bearer(token("alice"))))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.title").value("IllegalStateException")));
    }
}

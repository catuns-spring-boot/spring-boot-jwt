package xyz.catuns.spring.jwt.security.event;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.ApplicationListener;
import org.springframework.security.authentication.event.AbstractAuthenticationEvent;

import java.util.function.Supplier;

/**
 * Counts bearer token and API key authentications as {@code jwt.authentication}, tagged with
 * {@code method} ({@code bearer}, {@code api-key}), {@code result} ({@code success},
 * {@code failure}), {@code issuer} (a trusted issuer on success, {@code none} otherwise) and
 * {@code reason} ({@link AuthenticationFailureReason#tag()}, {@code none} on success). Every tag
 * has a bounded set of values: nothing comes from a rejected credential.
 */
public final class AuthenticationMetrics implements ApplicationListener<AbstractAuthenticationEvent> {

    /** The meter's name. */
    public static final String METER_NAME = "jwt.authentication";

    private final Supplier<MeterRegistry> registry;

    /** @param registry the registry, looked up on first use; {@code null} records nothing */
    public AuthenticationMetrics(Supplier<MeterRegistry> registry) {
        this.registry = registry;
    }

    @Override
    public void onApplicationEvent(AbstractAuthenticationEvent event) {
        if (event instanceof JwtAuthenticationSuccessEvent success) {
            count(success.getMethod(), "success", success.getIssuer(), "none");
        } else if (event instanceof JwtAuthenticationFailureEvent failure) {
            count(failure.getMethod(), "failure", AuthenticationEvents.NO_ISSUER, failure.getReason().tag());
        }
    }

    private void count(String method, String result, String issuer, String reason) {
        MeterRegistry meters = registry.get();
        if (meters == null) {
            return;
        }
        Counter.builder(METER_NAME)
                .description("Bearer token and API key authentications")
                .tag("method", method)
                .tag("result", result)
                .tag("issuer", issuer)
                .tag("reason", reason)
                .register(meters)
                .increment();
    }
}

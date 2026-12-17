package xyz.catuns.spring.jwt.autoconfigure;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.metamodel.EntityType;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.authentication.AuthenticationProvider;
import xyz.catuns.spring.jwt.auth.provider.UsernamePwdAuthenticationProvider;
import xyz.catuns.spring.jwt.auth.service.UserEntityService;
import xyz.catuns.spring.jwt.autoconfigure.domainapp.DomainApp;
import xyz.catuns.spring.jwt.autoconfigure.domainapp.PlainApp;
import xyz.catuns.spring.jwt.domain.DomainMetadata;

import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/** What jwt-domain and {@code @EnableJwtDomain} do to an application's JPA setup. */
class JwtDomainTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(JwtSecurityTest.RUNNER_CONFIGURATIONS)
            .withConfiguration(AutoConfigurations.of(
                    DataSourceAutoConfiguration.class, HibernateJpaAutoConfiguration.class,
                    DataJpaRepositoriesAutoConfiguration.class, TransactionAutoConfiguration.class))
            .withPropertyValues(JwtSecurityTest.PROPERTIES);

    private static Set<String> entities(EntityManagerFactory emf) {
        return emf.getMetamodel().getEntities().stream().map(EntityType::getName).collect(Collectors.toSet());
    }

    @Test
    void withoutEnableJwtDomain_libraryAddsNoEntities() {
        runner.withUserConfiguration(PlainApp.class).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(entities(context.getBean(EntityManagerFactory.class)))
                    .containsExactlyInAnyOrder("AppUser", "AppRole", "PurchaseOrder");
        });
    }

    @Test
    void enableJwtDomain_registersDomainMetadata() {
        runner.withUserConfiguration(DomainApp.class).run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(DomainMetadata.class);
            assertThat(context.getBean(DomainMetadata.class).hasUserRepository()).isTrue();
        });
    }

    @Test
    void enableJwtDomain_keepsTheApplicationsOtherEntities() {
        runner.withUserConfiguration(DomainApp.class).run(context ->
                assertThat(entities(context.getBean(EntityManagerFactory.class)))
                        .contains("AppUser", "AppRole", "PurchaseOrder"));
    }

    @Test
    void enableJwtDomain_createsUserEntityServiceAndProvider() {
        runner.withUserConfiguration(DomainApp.class).run(context -> {
            assertThat(context).hasSingleBean(UserEntityService.class);
            assertThat(context.getBean(AuthenticationProvider.class))
                    .isInstanceOf(UsernamePwdAuthenticationProvider.class);
        });
    }
}

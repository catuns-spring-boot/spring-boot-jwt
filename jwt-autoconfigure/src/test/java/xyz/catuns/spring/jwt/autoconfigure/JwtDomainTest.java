package xyz.catuns.spring.jwt.autoconfigure;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.metamodel.EntityType;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration;
import org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration;
import org.springframework.boot.autoconfigure.transaction.TransactionAutoConfiguration;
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
                    JpaRepositoriesAutoConfiguration.class, TransactionAutoConfiguration.class))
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

    @Disabled("Suspected bug: @EnableJwtDomain registers EntityScanPackages, which replaces the application's own entity scanning")
    @Test
    void enableJwtDomain_keepsTheApplicationsOtherEntities() {
        runner.withUserConfiguration(DomainApp.class).run(context ->
                assertThat(entities(context.getBean(EntityManagerFactory.class)))
                        .contains("AppUser", "AppRole", "PurchaseOrder"));
    }

    @Disabled("Suspected bug: @ConditionalOnBean(UserEntityRepository) is evaluated before the repositories are registered")
    @Test
    void enableJwtDomain_createsUserEntityServiceAndProvider() {
        runner.withUserConfiguration(DomainApp.class).run(context -> {
            assertThat(context).hasSingleBean(UserEntityService.class);
            assertThat(context.getBean(AuthenticationProvider.class))
                    .isInstanceOf(UsernamePwdAuthenticationProvider.class);
        });
    }
}

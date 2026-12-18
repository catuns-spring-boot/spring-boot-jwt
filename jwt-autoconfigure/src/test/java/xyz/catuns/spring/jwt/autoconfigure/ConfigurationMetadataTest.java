package xyz.catuns.spring.jwt.autoconfigure;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Checks the configuration metadata IDEs and spring-boot-properties-migrator read. */
class ConfigurationMetadataTest {

    private static JsonNode metadata() throws Exception {
        try (InputStream in = ConfigurationMetadataTest.class
                .getResourceAsStream("/META-INF/spring-configuration-metadata.json")) {
            return JsonMapper.builder().build().readTree(in);
        }
    }

    @Test
    void everyJwtPropertyIsDocumented() throws Exception {
        for (JsonNode property : metadata().get("properties")) {
            String name = property.get("name").asString();
            assertThat(property.path("description").asString()).as(name).isNotBlank().doesNotContain("{@");
        }
    }

    @Test
    void removed1xPropertiesAreErrors() throws Exception {
        List<String> removed = new ArrayList<>();
        for (JsonNode property : metadata().get("properties")) {
            String name = property.get("name").asString();
            JsonNode deprecation = property.get("deprecation");
            if (deprecation == null) {
                continue;
            }
            assertThat(deprecation.get("level").asString()).as(name).isEqualTo("error");
            assertThat(deprecation.path("reason").asString()).as(name).isNotBlank();
            removed.add(name);
        }
        assertThat(removed).contains("jwt.secret", "jwt.entity.enabled", "jwt.auth.enabled",
                "jwt.security.filter.generator", "jwt.security.generation.paths", "jwt.security.validation.header-name");
    }

    @Test
    void replacementsExist() throws Exception {
        List<String> names = new ArrayList<>();
        for (JsonNode property : metadata().get("properties")) {
            names.add(property.get("name").asString());
        }
        for (JsonNode property : metadata().get("properties")) {
            String replacement = property.path("deprecation").path("replacement").asString(null);
            if (replacement != null) {
                assertThat(names).as(property.get("name").asString()).contains(replacement);
            }
        }
    }
}

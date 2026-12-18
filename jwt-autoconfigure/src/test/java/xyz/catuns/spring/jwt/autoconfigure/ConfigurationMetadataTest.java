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
    void removedJwtEntityPropertiesAreErrors() throws Exception {
        List<String> removed = new ArrayList<>();
        for (JsonNode property : metadata().get("properties")) {
            String name = property.get("name").asString();
            if (!name.startsWith("jwt.entity.")) {
                continue;
            }
            JsonNode deprecation = property.get("deprecation");
            assertThat(deprecation).as(name + " deprecation").isNotNull();
            assertThat(deprecation.get("level").asString()).as(name).isEqualTo("error");
            assertThat(deprecation.path("reason").asString()).as(name).isNotBlank();
            removed.add(name);
        }
        assertThat(removed).containsExactlyInAnyOrder("jwt.entity.enabled", "jwt.entity.packages");
    }
}

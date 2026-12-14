package org.tsicoop.dpdpcms.util;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.networknt.schema.JsonSchema;
import com.networknt.schema.JsonSchemaFactory;
import com.networknt.schema.SpecVersion;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** A notice can be written in English or any Eighth Schedule language (s.5(3), s.6(3)). */
class PolicyLanguagesTest {
    private static final List<String> EIGHTH_SCHEDULE = List.of("as", "bn", "brx", "doi", "gu", "hi", "kn", "ks", "kok", "mai", "ml",
            "mni", "mr", "ne", "or", "pa", "sa", "sat", "sd", "ta", "te", "ur");

    private static String errors(String language) throws Exception {
        JsonSchema schema = JsonSchemaFactory.getInstance(SpecVersion.VersionFlag.V7)
                .getSchema(Files.readString(Path.of("web/WEB-INF/validator/create_policy.jschema")));
        String block = "{\"title\":\"t\",\"data_processing_purposes\":[],\"data_categories_details\":[],\"security_measures\":\"s\",\"language\":\"" + language + "\"}";
        return schema.validate(new ObjectMapper().readTree(
                "{\"_func\":\"create_policy\",\"policy_id\":\"p\",\"version\":\"1\",\"policy_content\":{\"" + language + "\":" + block + "}}")).toString();
    }

    @Test
    void englishAndAllTwentyTwoEighthScheduleLanguagesAreAccepted() throws Exception {
        assertEquals(22, EIGHTH_SCHEDULE.size());
        assertEquals("[]", errors("en"));
        for (String language : EIGHTH_SCHEDULE) assertEquals("[]", errors(language), language);
        assertNotEquals("[]", errors("xx"), "a code outside the list is still refused");
    }
}

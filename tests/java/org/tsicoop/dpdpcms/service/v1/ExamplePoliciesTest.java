package org.tsicoop.dpdpcms.service.v1;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.util.ChildRestriction;
import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.NoticeRoutes;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** The example policies are what implementers copy: each must pass the checks a new version meets on upload. */
class ExamplePoliciesTest {
    private static List<Path> examples() throws Exception {
        try (Stream<Path> s = Files.walk(Paths.get("examples/policy"))) {
            return s.filter(p -> p.toString().endsWith(".json")).sorted().toList();
        }
    }

    @Test
    void everyExamplePolicyCanBeSentForReviewWithNoWarnings() throws Exception {
        List<Path> files = examples();
        assertFalse(files.isEmpty(), "no example policies found");
        List<String> failures = new ArrayList<>();
        for (Path f : files) {
            JSONObject content = (JSONObject) new JSONParser().parse(Files.readString(f, StandardCharsets.UTF_8));
            JSONObject result = Policy.validatePolicyContent(content);
            if (!(Boolean) result.get("isValid")) failures.add(f + ": " + result.get("errors"));
            List<String> forReview = NoticeRoutes.problems(content);
            if (!forReview.isEmpty()) failures.add(f + ": " + forReview);
            List<String> warnings = new ArrayList<>(LegalBasis.warnings(content));
            warnings.addAll(ChildRestriction.warnings(content));
            warnings.addAll(NoticeRoutes.warnings(content));
            if (!warnings.isEmpty()) failures.add(f + ": " + warnings);
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }
}

package org.tsicoop.dpdpcms.service.v1; // Package changed as requested

import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.WidgetLabels;
import org.tsicoop.dpdpcms.util.AppPurposes;
import org.tsicoop.dpdpcms.framework.*; // Assuming these framework classes are available
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.PersonaRules;
import org.tsicoop.dpdpcms.util.PersonaStore;
import org.tsicoop.dpdpcms.util.PolicyCache;
import org.tsicoop.dpdpcms.util.PolicyVersion;
import org.tsicoop.dpdpcms.util.RopaDeriver;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern; // Not strictly needed for PolicyService, but kept for consistency with template

/**
 * PolicyService class for managing Consent Policies.
 * All operations are exposed via the POST method, using a '_func' attribute
 * in the JSON request body to specify the desired operation.
 */
public class Policy implements Action {

    // Regex for basic validation (not exhaustive for all fields, but for consistency)
    private static final Pattern POLICY_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{3,255}$");
    private static final Pattern VERSION_PATTERN = Pattern.compile("^[0-9]+\\.[0-9]+(\\.[0-9]+)?$"); // e.g., 1.0, 1.0.1
    private static final UUID ADMIN_FID_UUID = UUID.fromString("00000000-0000-0000-0000-000000000000");
    // Thread-safe in-memory cache for Policy lookups to minimize database round-trips

    /**
     * Handles all Policy Management operations via a single POST endpoint.
     * The specific operation is determined by the '_func' attribute in the JSON request body.
     *
     * @param req The HttpServletRequest containing the JSON input.
     * @param res The HttpServletResponse for sending the JSON output.
     */
    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        JSONObject input = null;
        JSONObject output = null;
        JSONArray outputArray = null;

        try {
            req.setCharacterEncoding("UTF-8");
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");

            res.setCharacterEncoding("UTF-8");
            res.setContentType("application/json; charset=UTF-8");

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", req.getRequestURI());
                return;
            }

            // Extract common parameters
            String policyIdStr = (String) input.get("policy_id");
            String versionStr = (String) input.get("version");
            versionStr = versionStr == null ? "" : versionStr.trim();
            String jurisdiction = (String) input.get("jurisdiction");
            UUID fiduciaryId = resolveFiduciaryId(req);
            boolean isAdmin = "ADMIN".equalsIgnoreCase(InputProcessor.getVerifiedRole(req));

            // Calls that address one existing version may omit 'version' when the policy has a
            // single open (non-archived) version; otherwise the caller must say which one.
            if (versionStr.isEmpty() && policyIdStr != null && !policyIdStr.isEmpty()
                    && (func.equalsIgnoreCase("get_policy") || func.equalsIgnoreCase("update_policy")
                    || func.equalsIgnoreCase("publish_policy") || func.equalsIgnoreCase("delete_policy"))) {
                // A read names the live version when no version is given, so a draft or a version under review never hides it.
                String soleVersion = func.equalsIgnoreCase("get_policy") ? PolicyVersion.liveVersion(policyIdStr) : null;
                if (soleVersion == null) soleVersion = PolicyVersion.soleOpenVersion(policyIdStr);
                if (soleVersion == null) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'version' is required for '" + func + "': policy '" + policyIdStr + "' does not have exactly one open version.", req.getRequestURI());
                    return;
                }
                versionStr = soleVersion;
            }

            switch (func.toLowerCase()) {
                case "list_active_policies":
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'list_active_policies'.", req.getRequestURI());
                        return;
                    }
                    outputArray = listActivePoliciesFromDb(fiduciaryId);
                    List<AppPurposes.Link> listLinks = AppPurposes.links(AppPurposes.callingApp(req));
                    if (!listLinks.isEmpty()) outputArray.removeIf(e -> AppPurposes.forPolicy(listLinks, (String) ((JSONObject) e).get("policy_id")) == null);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "list_policies":
                    String statusFilter = (String) input.get("status");
                    String search = (String) input.get("search");
                    String fidIdFilter = (String) input.get("fiduciary_id_filter"); // For listing policies of a specific fiduciary
                    UUID listFidId = null;
                    if (fidIdFilter != null && !fidIdFilter.isEmpty()) {
                        try { listFidId = UUID.fromString(fidIdFilter); } catch (IllegalArgumentException e) { /* handled below */ }
                    }
                    if (fidIdFilter != null && listFidId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'fiduciary_id_filter' format.", req.getRequestURI());
                        return;
                    }
                    int page = (input.get("page") instanceof Long) ? ((Long)input.get("page")).intValue() : 1;
                    int limit = (input.get("limit") instanceof Long) ? ((Long)input.get("limit")).intValue() : 10;

                    outputArray = listPoliciesFromDb(statusFilter, search, listFidId, page, limit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "get_policy":
                    if (policyIdStr == null || policyIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id' is required for 'get_policy'.", req.getRequestURI());
                        return;
                    }
                    Optional<JSONObject> policyOptional = getPolicyFromDb(policyIdStr, versionStr);
                    if (policyOptional.isPresent()) {
                        // A policy (including a DRAFT) belongs to one fiduciary: only its own callers may read it.
                        Object ownerFid = policyOptional.get().get("fiduciary_id");
                        if (!InputProcessor.callerOwns(req, ownerFid == null ? null : UUID.fromString(ownerFid.toString()))) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only read policies of your own fiduciary.", req.getRequestURI());
                            return;
                        }
                        output = policyOptional.get();
                        List<AppPurposes.Link> readLinks = AppPurposes.links(AppPurposes.callingApp(req));
                        if (!readLinks.isEmpty()) {
                            AppPurposes.Link link = AppPurposes.forPolicy(readLinks, policyIdStr);
                            if (link == null) {
                                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This App is not linked to policy '" + policyIdStr + "'.", req.getRequestURI());
                                return;
                            }
                            // A copy: the object just read is shared through the cache.
                            JSONObject limited = new JSONObject();
                            limited.putAll(output);
                            limited.put("policy_content", AppPurposes.filter((JSONObject) new JSONParser().parse((String) output.get("policy_content")), link.purposes).toJSONString());
                            output = limited;
                        }
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    } else {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Policy with ID '" + policyIdStr + "' and version '" + versionStr + "' not found.", req.getRequestURI());
                    }
                    break;

                case "get_active_policy":
                    if (fiduciaryId == null || jurisdiction == null || jurisdiction.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' and 'jurisdiction' are required for 'get_active_policy'.", req.getRequestURI());
                        return;
                    }
                    List<AppPurposes.Link> activeLinks = AppPurposes.links(AppPurposes.callingApp(req));
                    if (!activeLinks.isEmpty()) {
                        sendLinkedActivePolicy(input, activeLinks, fiduciaryId, jurisdiction, req, res);
                        return;
                    }
                    Optional<JSONObject> activePolicyOptional = getActivePolicyFromDb(fiduciaryId, jurisdiction);
                    if (activePolicyOptional.isPresent()) {
                        output = activePolicyOptional.get();
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    } else {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No active policy found for Fiduciary ID '" + fiduciaryId + "' and jurisdiction '" + jurisdiction + "'.", req.getRequestURI());
                    }
                    break;

                case "create_policy":
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    JSONObject policyContent = (JSONObject) input.get("policy_content");

                    if (!PolicyVersion.isValid(versionStr)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "A valid 'version' is required for 'create_policy': numbers separated by dots, at most 10 characters (e.g. 1.0 or 2.1.3).", req.getRequestURI());
                        return;
                    }
                    if (policyIdStr == null || policyIdStr.isEmpty() || jurisdiction == null || jurisdiction.isEmpty() || policyContent == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required fields (policy_id, jurisdiction, policy_content) for 'create_policy'.", req.getRequestURI());
                        return;
                    }
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Could not resolve fiduciary. DPO users are resolved automatically; admin users must supply 'fiduciary_id' in the request.", req.getRequestURI());
                        return;
                    }

                    Timestamp effectiveDate = Timestamp.from(Instant.now());

                    if (policyExists(policyIdStr, versionStr)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Policy with ID '" + policyIdStr + "' and version '" + versionStr + "' already exists.", req.getRequestURI());
                        return;
                    }
                    if (!fiduciaryExists(fiduciaryId)) { // Helper to check if fiduciary exists
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Fiduciary with ID '" + fiduciaryId + "' not found.", req.getRequestURI());
                        return;
                    }

                    output = savePolicyToDb(policyIdStr, versionStr, fiduciaryId, effectiveDate, jurisdiction, policyContent, "DRAFT");
                    addDraftWarnings(output, fiduciaryId, policyContent);
                    OutputProcessor.send(res, HttpServletResponse.SC_CREATED, output);
                    break;

                case "update_policy":
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    if (policyIdStr == null || policyIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id' is required for 'update_policy'.", req.getRequestURI());
                        return;
                    }
                    Optional<JSONObject> existingPolicy = getPolicyFromDb(policyIdStr, versionStr);
                    if (existingPolicy.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Policy with ID '" + policyIdStr + "' and version '" + versionStr + "' not found.", req.getRequestURI());
                        return;
                    }
                    String currentStatus = (String) existingPolicy.get().get("status");
                    if (!"DRAFT".equalsIgnoreCase(currentStatus)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only DRAFT policies can be updated. Current status: " + currentStatus, req.getRequestURI());
                        return;
                    }
                    if (!isAdmin) {
                        UUID existingPolicyFid = existingPolicy.get().get("fiduciary_id") != null
                                ? UUID.fromString((String) existingPolicy.get().get("fiduciary_id")) : null;
                        if (fiduciaryId == null || !fiduciaryId.equals(existingPolicyFid)) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only update your own fiduciary's policies.", req.getRequestURI());
                            return;
                        }
                    }

                    policyContent = (JSONObject) input.get("policy_content");
                    jurisdiction = (String) input.get("jurisdiction");

                    if (policyContent == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "No fields provided for update for 'update_policy'.", req.getRequestURI());
                        return;
                    }

                    output = updatePolicyInDb(policyIdStr, versionStr, fiduciaryId, policyContent);
                    addDraftWarnings(output, UUID.fromString((String) existingPolicy.get().get("fiduciary_id")), policyContent);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "publish_policy":
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    if (policyIdStr == null || policyIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id' is required for 'publish_policy'.", req.getRequestURI());
                        return;
                    }
                    existingPolicy = getPolicyFromDb(policyIdStr, versionStr);
                    if (existingPolicy.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Policy with ID '" + policyIdStr + "' not found.", req.getRequestURI());
                        return;
                    }
                    currentStatus = (String) existingPolicy.get().get("status");
                    if ("ACTIVE".equalsIgnoreCase(currentStatus)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Policy is already ACTIVE.", req.getRequestURI());
                        return;
                    }
                    if ("ARCHIVED".equalsIgnoreCase(currentStatus) || "EXPIRED".equalsIgnoreCase(currentStatus)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Cannot publish an ARCHIVED or EXPIRED policy.", req.getRequestURI());
                        return;
                    }

                    // Get fiduciary_id and jurisdiction from the policy itself for deactivation logic
                    UUID policyFidId = UUID.fromString((String)existingPolicy.get().get("fiduciary_id"));
                    String policyJurisdiction = (String)existingPolicy.get().get("jurisdiction");

                    if (!isAdmin && !policyFidId.equals(fiduciaryId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only publish your own fiduciary's policies.", req.getRequestURI());
                        return;
                    }

                    PersonaStore.Refusal personaRefusal = PersonaStore.checkSubmission(policyFidId, policyIdStr, versionStr);
                    if (personaRefusal != null) {
                        OutputProcessor.errorResponse(res, personaRefusal.overlap ? HttpServletResponse.SC_CONFLICT : HttpServletResponse.SC_BAD_REQUEST,
                                personaRefusal.overlap ? "Conflict" : "Bad Request", personaRefusal.message, req.getRequestURI());
                        return;
                    }

                    // Drafts saved before these fields were checked are checked here; so is what a draft may still lack.
                    JSONObject submitted = (JSONObject) new JSONParser().parse((String) existingPolicy.get().get("policy_content"));
                    List<String> additionProblems = policyAdditionProblems(submitted);
                    additionProblems.addAll(org.tsicoop.dpdpcms.util.NoticeRoutes.problems(submitted));
                    if (!additionProblems.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Policy Logic Violations: [" + String.join(" | ", additionProblems) + "]", req.getRequestURI());
                        return;
                    }
                    boolean askAgain = Boolean.TRUE.equals(input.get("ask_everyone_again"));
                    String askReason = input.get("ask_again_reason") == null ? "" : input.get("ask_again_reason").toString().trim();
                    if (askAgain && (askReason.length() < 10 || askReason.length() > 500)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'ask_again_reason' must say why everyone is asked again (10 to 500 characters).", req.getRequestURI());
                        return;
                    }

                    publishPolicyInDb(policyIdStr, versionStr, policyFidId, policyJurisdiction, askAgain ? askReason : null);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Policy published successfully."); }});
                    break;

                case "list_personas":
                case "add_persona":
                case "remove_persona":
                    handlePersonas(func.toLowerCase(), input, fiduciaryId, req, res);
                    break;

                case "delete_policy": // Soft delete
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    if (policyIdStr == null || policyIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id' is required for 'delete_policy'.", req.getRequestURI());
                        return;
                    }
                    existingPolicy = getPolicyFromDb(policyIdStr, versionStr);
                    if (existingPolicy.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Policy with ID '" + policyIdStr + "' not found.", req.getRequestURI());
                        return;
                    }
                    UUID deletePolicyFid = existingPolicy.get().get("fiduciary_id") != null
                            ? UUID.fromString((String) existingPolicy.get().get("fiduciary_id")) : null;
                    if (!isAdmin && (fiduciaryId == null || !fiduciaryId.equals(deletePolicyFid))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only delete your own fiduciary's policies.", req.getRequestURI());
                        return;
                    }
                    deletePolicyFromDb(deletePolicyFid, policyIdStr, versionStr);
                    OutputProcessor.send(res, HttpServletResponse.SC_NO_CONTENT, null);
                    break;
                default:
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Unknown or unsupported '_func' value: " + func, req.getRequestURI());
                    break;
            }

        } catch (SQLException e) {
            System.err.println("[ERROR] Policy.service (SQL): " + e);
            String sqlMsg = e.getMessage() != null ? e.getMessage() : "A database error occurred.";
            int sqlStatus = sqlMsg.startsWith("Publication Conflict") || sqlMsg.startsWith("Publishing failed")
                    ? HttpServletResponse.SC_CONFLICT : HttpServletResponse.SC_INTERNAL_SERVER_ERROR;
            OutputProcessor.errorResponse(res, sqlStatus, "Database Error", sqlMsg, req.getRequestURI());
        } catch (ParseException e) {
            System.err.println("[ERROR] Policy.service (parse): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid request format.", req.getRequestURI());
        } catch (IllegalArgumentException e) {
            System.err.println("[ERROR] Policy.service (arg): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid input.", req.getRequestURI());
        } catch (Exception e) {
            System.err.println("[ERROR] Policy.service: " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", "An internal error occurred.", req.getRequestURI());
        }
    }

    /**
     * Validates the HTTP method and request content type.
     * @param method The HTTP method of the request.
     * @param req The HttpServletRequest.
     * @param res The HttpServletResponse.
     * @return true if validation passes, false otherwise.
     */
    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        boolean valid = false;

        if (!"POST".equalsIgnoreCase(method)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST method is supported for Policy Management operations.", req.getRequestURI());
            return false;
        }
        boolean validbasics = InputProcessor.validate(req, res); // This validates content-type and basic body parsing
        if(validbasics){
            valid = validateFinerPolicyDetails(req, res);
        }
        return valid;
    }

    /**
     * Validates the policy logic using the request and response objects.
     * Collates business rule violations and sends a 400 response if invalid.
     */
    public boolean validateFinerPolicyDetails(HttpServletRequest req, HttpServletResponse res) {

        try {
            JSONObject input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");
            if(!func.equalsIgnoreCase("create_policy") && !func.equalsIgnoreCase("update_policy")) {
                return true;
            }
            else {
                JSONObject policyContent = (JSONObject) input.get("policy_content");

                if (policyContent == null || policyContent.isEmpty()) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Validation Error", "The 'policy_content' object is required.", req.getRequestURI());
                    return false;
                }

                // Call the internal validator which returns a JSONObject
                JSONObject result = validatePolicyContent(policyContent);

                if (!(Boolean) result.get("isValid")) {
                    JSONArray errors = (JSONArray) result.get("errors");
                    // Collate all errors into a formatted string similar to JSON Schema validation output
                    String collatedErrors = "Policy Logic Violations: [" + String.join(" | ", errors) + "]";
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", collatedErrors, req.getRequestURI());
                    return false;
                }
            }
        } catch (Exception e) {
            System.err.println("[ERROR] Policy.validate: " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid request format.", req.getRequestURI());
        }
        return true;
    }

    /**
     * Internal logic to validate policy structure and referential integrity.
     * @param policyContent The 'policy_content' object from the request.
     * @return JSONObject containing {"isValid": boolean, "errors": JSONArray}
     */
    public static JSONObject validatePolicyContent(JSONObject policyContent) {
        JSONObject result = new JSONObject();
        JSONArray errors = new JSONArray();
        result.put("isValid", true);
        result.put("errors", errors);

        Set<String> languages = policyContent.keySet();
        Map<String, Set<String>> languageToPurposeIds = new HashMap<>();

        for (String lang : languages) {
            JSONObject langData = (JSONObject) policyContent.get(lang);

            // 1. Gather defined categories for referential integrity check
            JSONArray categories = (JSONArray) langData.get("data_categories_details");
            Set<String> definedCategoryIds = new HashSet<>();
            if (categories != null) {
                for (Object obj : categories) {
                    JSONObject cat = (JSONObject) obj;
                    definedCategoryIds.add((String) cat.get("id"));
                }
            }

            // 2. Validate Purposes within this language
            JSONArray purposes = (JSONArray) langData.get("data_processing_purposes");
            Set<String> currentLangPurposeIds = new HashSet<>();

            if (purposes != null) {
                for (int i = 0; i < purposes.size(); i++) {
                    JSONObject purpose = (JSONObject) purposes.get(i);
                    String pid = (String) purpose.get("id");

                    // Rule: ID Uniqueness within language
                    if (!currentLangPurposeIds.add(pid)) {
                        errors.add(String.format("[%s] Duplicate purpose ID: %s", lang, pid));
                        result.put("isValid", false);
                    }

                    // Rule: Retention Start Event Domain
                    String startEvent = (String) purpose.get("retention_start_event");
                    if (startEvent != null && !startEvent.equals("COLLECTION") && !startEvent.equals("CESSATION")) {
                        errors.add(String.format("[%s] Purpose '%s' has invalid start event: %s. Must be COLLECTION or CESSATION.", lang, pid, startEvent));
                        result.put("isValid", false);
                    }
                }
            } else {
                errors.add(String.format("[%s] Missing 'data_processing_purposes' array.", lang));
                result.put("isValid", false);
            }
            languageToPurposeIds.put(lang, currentLangPurposeIds);
        }

        // 3. Rule: Cross-Language Parity (All languages must have identical purpose IDs)
        if (languages.size() > 1) {
            Iterator<Map.Entry<String, Set<String>>> it = languageToPurposeIds.entrySet().iterator();
            Map.Entry<String, Set<String>> first = it.next();
            while (it.hasNext()) {
                Map.Entry<String, Set<String>> current = it.next();
                if (!first.getValue().equals(current.getValue())) {
                    errors.add(String.format("Language Parity Failure: Purpose IDs in '%s' do not match '%s'.", current.getKey(), first.getKey()));
                    result.put("isValid", false);
                }
            }
        }

        for (String problem : policyAdditionProblems(policyContent)) {
            errors.add(problem);
            result.put("isValid", false);
        }

        return result;
    }

    private static List<String> policyAdditionProblems(JSONObject policyContent) {
        List<String> problems = new java.util.ArrayList<>(LegalBasis.problems(policyContent));
        problems.addAll(org.tsicoop.dpdpcms.util.ChildRestriction.problems(policyContent));
        problems.addAll(WidgetLabels.problems(policyContent));
        return problems;
    }

    // --- Personas ---

    private void handlePersonas(String func, JSONObject input, UUID fiduciaryId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        if (!"list_personas".equals(func) && InputProcessor.rejectIfOperator(req, res)) return;
        if (fiduciaryId == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for '" + func + "'.", req.getRequestURI());
            return;
        }
        if (!InputProcessor.callerOwns(req, fiduciaryId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only manage your own fiduciary's personas.", req.getRequestURI());
            return;
        }
        if ("list_personas".equals(func)) {
            OutputProcessor.send(res, HttpServletResponse.SC_OK, PersonaStore.describe(fiduciaryId));
            return;
        }
        String persona = (String) input.get("persona_id");
        if (persona == null || persona.isEmpty()) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'persona_id' is required for '" + func + "'.", req.getRequestURI());
            return;
        }
        String actor = InputProcessor.getEmail(req);
        if ("add_persona".equals(func)) {
            if (!PersonaRules.isValidNewId(persona)) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "A persona ID has 2 to 64 lower-case letters, digits or underscores, and starts with a letter.", req.getRequestURI());
                return;
            }
            if (!PersonaStore.add(fiduciaryId, persona, actor)) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Persona '" + persona + "' is already on the list.", req.getRequestURI());
                return;
            }
        } else {
            if (PersonaRules.BUILT_IN.contains(persona)) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Persona '" + persona + "' is built in and cannot be removed.", req.getRequestURI());
                return;
            }
            List<String> users = PersonaStore.usedBy(fiduciaryId, persona);
            if (!users.isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Persona '" + persona + "' is used by: " + String.join(", ", users) + ". Archive those versions first.", req.getRequestURI());
                return;
            }
            if (!PersonaStore.remove(fiduciaryId, persona)) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Persona '" + persona + "' is not on the list.", req.getRequestURI());
                return;
            }
        }
        boolean added = "add_persona".equals(func);
        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                added ? "PERSONA_ADDED" : "PERSONA_REMOVED", "persona:" + persona + (actor == null ? "" : ", by:" + actor));
        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("persona_id", persona);
        OutputProcessor.send(res, added ? HttpServletResponse.SC_CREATED : HttpServletResponse.SC_OK, out);
    }

    /** Warnings that do not stop a draft: persona overlaps, purposes resting on s.7 that do not say why, and child-restricted purposes marked mandatory, a missing withdrawal route, Board statement or DPO contact (refused only when sent for review), and a contact with no email address or phone number. */
    private void addDraftWarnings(JSONObject output, UUID fiduciaryId, JSONObject policyContent) throws SQLException {
        List<String> warnings = new java.util.ArrayList<>(PersonaStore.draftWarnings(fiduciaryId, policyContent));
        warnings.addAll(LegalBasis.warnings(policyContent));
        warnings.addAll(org.tsicoop.dpdpcms.util.ChildRestriction.warnings(policyContent));
        // Needed before the version is sent for review, not to save a draft.
        for (String w : org.tsicoop.dpdpcms.util.NoticeRoutes.problems(policyContent)) warnings.add(w + " Needed before the version is sent for review.");
        warnings.addAll(org.tsicoop.dpdpcms.util.NoticeRoutes.warnings(policyContent));
        if (warnings.isEmpty()) return;
        JSONArray list = new JSONArray();
        list.addAll(warnings);
        output.put("warnings", list);
    }

    // --- Helper Methods for Policy Management ---

    /**
     * Resolves the fiduciary ID from the authenticated operator's record.
     * The JWT identifies the caller by email; we look up their fiduciary_id
     * in the operators table so the frontend never needs to supply it.
     */
    private UUID resolveFiduciaryId(HttpServletRequest req) throws SQLException {
        // 1. Derive from the authenticated operator's DB record (covers DPOs implicitly)
        String authHeader = req.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String email = JWTUtil.getEmailFromToken(authHeader.substring(7));
            PoolDB pool = new PoolDB();
            Connection conn = null;
            PreparedStatement pstmt = null;
            ResultSet rs = null;
            try {
                conn = pool.getConnection();
                pstmt = conn.prepareStatement("SELECT fiduciary_id FROM operators WHERE email_hmac = " + DbEncryption.HMAC);
                DbEncryption.bindHmac(pstmt, 1, email);
                rs = pstmt.executeQuery();
                if (rs.next()) {
                    Object fid = rs.getObject("fiduciary_id");
                    if (fid != null) return (UUID) fid;
                }
            } finally {
                pool.cleanup(rs, pstmt, conn);
            }
        }

        // 2. Fall back to request body - required for ADMIN users not bound to a fiduciary
        try {
            JSONObject input = InputProcessor.getInput(req);
            if (input != null) {
                String fidStr = (String) input.get("fiduciary_id");
                if (fidStr != null && !fidStr.isEmpty()) {
                    try { return UUID.fromString(fidStr); } catch (IllegalArgumentException e) { /* invalid format, ignore */ }
                }
            }
        } catch (Exception e) { /* request body unavailable or unparseable */ }
        return null;
    }

    /**
     * Checks if a policy version already exists.
     */
    boolean policyExists(String policyId, String version) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool;
        try (OrgScope.Scope every = OrgScope.all()) { // IDs are unique across organisations (db/47)
            pool = new PoolDB(); // the connection keeps this scope
        }
        String sql = "SELECT COUNT(*) FROM consent_policies WHERE id = ? AND version = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            rs = pstmt.executeQuery();
            return rs.next() && rs.getInt(1) > 0;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    /**
     * Checks if a fiduciary exists.
     */
    private boolean fiduciaryExists(UUID fiduciaryId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT COUNT(*) FROM fiduciaries WHERE id = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            return rs.next() && rs.getInt(1) > 0;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    /**
     * Returns all ACTIVE policies for a fiduciary (title + metadata only, no policy_content body).
     * Used by the data principal portal to build the policy selector.
     */
    private JSONArray listActivePoliciesFromDb(UUID fiduciaryId) throws SQLException {
        JSONArray result = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT id, version, jurisdiction, effective_date, policy_content " +
                "FROM consent_policies WHERE fiduciary_id = ? AND status = 'ACTIVE' AND effective_date <= NOW() " +
                "ORDER BY effective_date DESC";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject entry = new JSONObject();
                entry.put("policy_id", rs.getString("id"));
                entry.put("version", rs.getString("version"));
                entry.put("jurisdiction", rs.getString("jurisdiction"));
                entry.put("effective_date", rs.getTimestamp("effective_date").toInstant().toString());
                // Extract display title from the multilingual policy_content JSONB
                String title = extractPolicyTitle(rs.getString("policy_content"));
                entry.put("title", title);
                result.add(entry);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /**
     * Extracts the policy title from the multilingual policy_content JSONB string.
     * Prefers the "en" language entry; falls back to the first available language.
     */
    private String extractPolicyTitle(String policyContentJson) {
        try {
            JSONObject map = (JSONObject) new org.json.simple.parser.JSONParser().parse(policyContentJson);
            JSONObject langContent = map.containsKey("en") ? (JSONObject) map.get("en") : (JSONObject) map.values().iterator().next();
            if (langContent != null && langContent.containsKey("title")) {
                return (String) langContent.get("title");
            }
        } catch (Exception ignored) {}
        return "Policy";
    }

    /**
     * Retrieves a list of policies from the database.
     */
    private JSONArray listPoliciesFromDb(String statusFilter, String search, UUID fiduciaryIdFilter, int page, int limit) throws SQLException {
        JSONArray policiesArray = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        StringBuilder sqlBuilder = new StringBuilder("SELECT id, version, fiduciary_id, effective_date, status, jurisdiction, created_at, last_updated_at FROM consent_policies WHERE status is not null");
        List<Object> params = new ArrayList<>();

        if (statusFilter != null && !statusFilter.isEmpty()) {
            sqlBuilder.append(" AND status = ?");
            params.add(statusFilter);
        }
        if (search != null && !search.isEmpty()) {
            sqlBuilder.append(" AND id LIKE ?");
            params.add("%" + search + "%");
        }
        if (fiduciaryIdFilter != null) {
            sqlBuilder.append(" AND fiduciary_id = ?");
            params.add(fiduciaryIdFilter);
        }
        sqlBuilder.append(" ORDER BY effective_date DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add((page - 1) * limit);

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }
            rs = pstmt.executeQuery();

            while (rs.next()) {
                JSONObject policy = new JSONObject();
                policy.put("id", rs.getString("id"));
                policy.put("version", rs.getString("version"));
                policy.put("fiduciary_id", rs.getString("fiduciary_id"));
                policy.put("effective_date", rs.getTimestamp("effective_date").toInstant().toString());
                policy.put("status", rs.getString("status"));
                policy.put("jurisdiction", rs.getString("jurisdiction"));
                policy.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                policy.put("last_updated_at", rs.getTimestamp("last_updated_at").toInstant().toString());
                policiesArray.add(policy);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return policiesArray;
    }

    /**
     * Retrieves a policy from the database.
     * Uses a ConcurrentHashMap to cache results and minimize latency.
     */
    protected Optional<JSONObject> getPolicyFromDb(String policyId, String version) throws SQLException {
        // 1. Return from cache if present (keyed by policy_id + version)
        JSONObject cached = PolicyCache.get(policyId, version);
        if (cached != null) {
            return Optional.of(cached);
        }

        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at FROM consent_policies WHERE id = ? AND version = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                JSONObject policy = new JSONObject();
                policy.put("policy_id", rs.getString("id"));
                policy.put("version", rs.getString("version"));
                policy.put("fiduciary_id", rs.getString("fiduciary_id"));
                policy.put("effective_date", rs.getTimestamp("effective_date").toInstant().toString());
                policy.put("status", rs.getString("status"));
                policy.put("jurisdiction", rs.getString("jurisdiction"));
                policy.put("policy_content", rs.getString("policy_content"));
                policy.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                policy.put("last_updated_at", rs.getTimestamp("last_updated_at").toInstant().toString());

                // 2. Populate cache on successful lookup
                PolicyCache.put(policyId, version, policy);
                return Optional.of(policy);
            }
        } catch (Exception e) {
            throw new SQLException("Failed to parse policy_content: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return Optional.empty();
    }

    /**
     * get_active_policy for an App linked to purposes: the active version of the linked policy, limited in every language
     * to the App's purposes. An App with several links says which with 'policy_id'; 'purpose_ids' narrows the list further.
     */
    private void sendLinkedActivePolicy(JSONObject input, List<AppPurposes.Link> links, UUID fiduciaryId, String jurisdiction,
                                        HttpServletRequest req, HttpServletResponse res) throws SQLException {
        if (!fiduciaryId.equals(InputProcessor.getCallerFiduciaryId(req))) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only read policies of your own fiduciary.", req.getRequestURI());
            return;
        }
        Object audience = input.get("audience"), wantedPolicy = input.get("policy_id");
        AppPurposes.Link chosen = null;
        if (wantedPolicy != null) {
            for (AppPurposes.Link l : links) if (l.policyId.equals(wantedPolicy.toString())) chosen = l;
            if (chosen == null) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This App is not linked to policy '" + wantedPolicy + "'.", req.getRequestURI());
                return;
            }
        } else if (audience == null) {
            if (links.size() == 1) chosen = links.get(0);
        } else {
            long same = links.stream().filter(l -> l.audience.equals(audience)).count();
            if (same == 1) chosen = links.stream().filter(l -> l.audience.equals(audience)).findFirst().get();
        }
        final AppPurposes.Link link = chosen;
        if (link == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Name the 'policy_id' you want. This App is linked to: " +
                    links.stream().map(l -> l.policyId).collect(java.util.stream.Collectors.joining(", ")) + ".", req.getRequestURI());
            return;
        }
        Set<String> allowed = new LinkedHashSet<>(link.purposes);
        if (input.get("purpose_ids") != null) {
            if (!(input.get("purpose_ids") instanceof JSONArray) || ((JSONArray) input.get("purpose_ids")).isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'purpose_ids' must be a list of purpose IDs.", req.getRequestURI());
                return;
            }
            Set<String> asked = new LinkedHashSet<>();
            for (Object o : (JSONArray) input.get("purpose_ids")) asked.add(String.valueOf(o));
            List<String> outside = asked.stream().filter(a -> !link.purposes.contains(a)).collect(java.util.stream.Collectors.toList());
            if (!outside.isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This App is not linked to these purposes: " + String.join(", ", outside) + ".", req.getRequestURI());
                return;
            }
            allowed = asked;
        }
        Optional<JSONObject> found = queryActivePolicy("id = ? AND fiduciary_id = ? AND jurisdiction = ?", link.policyId, fiduciaryId, jurisdiction);
        if (found.isEmpty()) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "The linked policy '" + link.policyId + "' has no active version for jurisdiction '" + jurisdiction + "'.", req.getRequestURI());
            return;
        }
        JSONObject policy = found.get();
        policy.put("policy_content", AppPurposes.filter((JSONObject) policy.get("policy_content"), allowed));
        policy.put("audience", link.audience);
        OutputProcessor.send(res, HttpServletResponse.SC_OK, policy);
    }

    protected Optional<JSONObject> getActivePolicyFromDb(UUID fiduciaryId, String jurisdiction) throws SQLException {
        return queryActivePolicy("fiduciary_id = ? AND jurisdiction = ?", fiduciaryId, jurisdiction);
    }

    private Optional<JSONObject> queryActivePolicy(String where, Object... values) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at FROM consent_policies WHERE " + where + " AND status = 'ACTIVE' AND effective_date <= NOW() ORDER BY effective_date DESC LIMIT 1";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            for (int i = 0; i < values.length; i++) pstmt.setObject(i + 1, values[i]);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                JSONObject policy = new JSONObject();
                policy.put("policy_id", rs.getString("id"));
                policy.put("version", rs.getString("version"));
                policy.put("fiduciary_id", rs.getString("fiduciary_id"));
                policy.put("effective_date", rs.getTimestamp("effective_date").toInstant().toString());
                policy.put("status", rs.getString("status"));
                policy.put("jurisdiction", rs.getString("jurisdiction"));
                policy.put("policy_content", new JSONParser().parse(rs.getString("policy_content")));
                policy.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                policy.put("last_updated_at", rs.getTimestamp("last_updated_at").toInstant().toString());
                return Optional.of(policy);
            }
        } catch (ParseException e) {
            throw new SQLException("Failed to parse policy_content: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return Optional.empty();
    }

    JSONObject savePolicyToDb(String policyId, String version, UUID fiduciaryId, Timestamp effectiveDate, String jurisdiction, JSONObject policyContent, String status) throws SQLException {
        JSONObject output = new JSONObject();
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        String sql = "INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, NOW(),NOW())";
        boolean success = false;

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            pstmt.setObject(3, fiduciaryId);
            pstmt.setTimestamp(4, effectiveDate);
            pstmt.setString(5, status);
            pstmt.setString(6, jurisdiction);
            pstmt.setString(7, policyContent.toJSONString());

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Creating policy failed, no rows affected.");
            }

            output.put("policy_id", policyId);
            output.put("version", version);
            output.put("message", "Policy created successfully.");
            success = true;
        } finally {
            pool.cleanup(null, pstmt, conn);
        }

        // Instrument audit log only after connection is returned to pool
        if (success) {
            new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId, "POLICY_CREATED", "ID: " + policyId);
        }
        return new JSONObject() {{ put("success", true); put("data", output); }};
    }

    private JSONObject updatePolicyInDb(String policyId, String version, UUID fiduciaryId, JSONObject policyContent) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        boolean success = false;

        StringBuilder sqlBuilder = new StringBuilder("UPDATE consent_policies SET last_updated_at = NOW()");
        List<Object> params = new ArrayList<>();
        if (fiduciaryId != null) { sqlBuilder.append(", fiduciary_id = ?"); params.add(fiduciaryId); }
        if (policyContent != null) { sqlBuilder.append(", policy_content = ?::jsonb"); params.add(policyContent.toJSONString()); }

        sqlBuilder.append(" WHERE id = ? AND version = ? AND status = 'DRAFT'");
        params.add(policyId);
        params.add(version);

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Updating policy failed, not found or not in DRAFT status.");
            }
            success = true;
        } finally {
            PolicyCache.remove(policyId, version);
            pool.cleanup(null, pstmt, conn);
        }

        // Instrument audit log only after connection is returned to pool
        if (success) {
            new Audit().logEventAsync("DPO", (fiduciaryId != null ? fiduciaryId : ADMIN_FID_UUID), Constants.SERVICE_TYPE_DPO_CONSOLE, (fiduciaryId != null ? fiduciaryId : ADMIN_FID_UUID), "POLICY_UPDATED", "ID: " + policyId);
        }
        return new JSONObject() {{ put("success", true); put("message", "Policy updated successfully."); }};
    }

    /** @param askAgainReason non-null to ask everyone again once this version is live */
    private void publishPolicyInDb(String policyId, String version, UUID fiduciaryId, String jurisdiction, String askAgainReason) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmtCheck = null;
        PreparedStatement pstmtActivate = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        boolean success = false;

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);

            // 1. Extract Purpose IDs from the target policy
            Set<String> targetPurposes = new HashSet<>();
            String fetchSql = "SELECT policy_content FROM consent_policies WHERE id = ? AND version = ?";
            try (PreparedStatement pFetch = conn.prepareStatement(fetchSql)) {
                pFetch.setString(1, policyId);
                pFetch.setString(2, version);
                try (ResultSet rsFetch = pFetch.executeQuery()) {
                    if (rsFetch.next()) {
                        targetPurposes = extractPurposeIdsFromContent(rsFetch.getString("policy_content"));
                    }
                }
            }

            // 2. Scan all currently ACTIVE/UNDER_REVIEW policies for the fiduciary for potential collisions
            Set<String> activePurposes = new HashSet<>();
            // Other versions of this same policy are not conflicts: a new version supersedes the active one when it goes live
            // (see Ropa.activatePolicyIfComplete, which archives the old version).
            String scanSql = "SELECT policy_content FROM consent_policies WHERE fiduciary_id = ? AND status IN ('ACTIVE', 'UNDER_REVIEW') AND id != ?";
            pstmtCheck = conn.prepareStatement(scanSql);
            pstmtCheck.setObject(1, fiduciaryId);
            pstmtCheck.setString(2, policyId);
            rs = pstmtCheck.executeQuery();
            while (rs.next()) {
                activePurposes.addAll(extractPurposeIdsFromContent(rs.getString("policy_content")));
            }

            // 3. Collision Logic: Ensure no duplicate Purpose IDs exist in the active set
            Set<String> collisions = new HashSet<>(targetPurposes);
            collisions.retainAll(activePurposes);
            if (!collisions.isEmpty()) {
                throw new SQLException("Publication Conflict: The following Purpose IDs are already defined in other active policies for this fiduciary: " + collisions + ". Archive or revise the conflicting policy first.");
            }

            // 4. Update target to UNDER_REVIEW - DPO activates via ROPA approval
            String activateSql = "UPDATE consent_policies SET status = 'UNDER_REVIEW', ask_everyone_again = ?, ask_again_reason = ?, last_updated_at = NOW() WHERE id = ? AND version = ?";
            pstmtActivate = conn.prepareStatement(activateSql);
            pstmtActivate.setBoolean(1, askAgainReason != null);
            pstmtActivate.setString(2, askAgainReason);
            pstmtActivate.setString(3, policyId);
            pstmtActivate.setString(4, version);

            if (pstmtActivate.executeUpdate() == 0) {
                throw new SQLException("Publishing failed: policy not found.");
            }

            conn.commit();
            success = true;
        } catch (SQLException e) {
            if (conn != null) conn.rollback();
            throw e;
        } finally {
            PolicyCache.remove(policyId, version);
            pool.cleanup(rs, pstmtCheck, null);
            pool.cleanup(null, pstmtActivate, conn);
        }

        if (success) {
            new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId, "POLICY_PUBLISHED", "ID: " + policyId);
            if (askAgainReason != null) {
                new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId, "POLICY_ASK_EVERYONE_AGAIN",
                        "ID: " + policyId + " version=" + version + " reason=" + askAgainReason);
            }
            try {
                RopaDeriver.deriveFromPolicy(policyId, version, fiduciaryId);
            } catch (Exception e) {
                System.err.println("ROPA derivation failed for policy " + policyId + ": " + e.getMessage());
            }
        }
    }

    /**
     * Internal logic to extract Purpose IDs from the JSONB policy content.
     */
    private Set<String> extractPurposeIdsFromContent(String policyContentStr) {
        Set<String> ids = new HashSet<>();
        try {
            if (policyContentStr == null || policyContentStr.isEmpty()) return ids;
            JSONObject content = (JSONObject) new JSONParser().parse(policyContentStr);
            if (content.isEmpty()) return ids;

            // Reference the first available language (integrity checks ensure parity)
            String lang = (String) content.keySet().iterator().next();
            JSONObject langObj = (JSONObject) content.get(lang);
            JSONArray purposes = (JSONArray) langObj.get("data_processing_purposes");

            if (purposes != null) {
                for (Object obj : purposes) {
                    JSONObject p = (JSONObject) obj;
                    String pid = (String) p.get("id");
                    if (pid != null) ids.add(pid);
                }
            }
        } catch (Exception e) { /* Content structure invalid or unparseable */ }
        return ids;
    }



    private void deletePolicyFromDb(UUID fiduciaryId, String policyId, String version) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        boolean success = false;

        try {
            conn = pool.getConnection();

            pstmt = conn.prepareStatement("UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = ? AND version = ? AND fiduciary_id = ?");
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            pstmt.setObject(3, fiduciaryId);
            pstmt.executeUpdate();
            pool.cleanup(null, pstmt, null);

            // Retire the ROPA entries linked to this policy -- but only once no other version of
            // it is still open, since ROPA links are by policy id (not version).
            pstmt = conn.prepareStatement(
                "UPDATE ropa_entries SET status = 'retired', updated_at = NOW() " +
                "WHERE linked_policy_ids @> ?::jsonb AND status != 'retired' " +
                "AND NOT EXISTS (SELECT 1 FROM consent_policies WHERE id = ? AND fiduciary_id = ? AND status <> 'ARCHIVED')"
            );
            pstmt.setString(1, "[\"" + policyId + "\"]");
            pstmt.setString(2, policyId);
            pstmt.setObject(3, fiduciaryId);
            pstmt.executeUpdate();

            success = true;
        } finally {
            PolicyCache.remove(policyId, version);
            pool.cleanup(null, pstmt, conn);
        }

        if (success) {
            new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId, "POLICY_DELETED", "ID: " + policyId);
            new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId, "ROPA_AUTO_RETIRED", "Policy archived: " + policyId);
        }
    }
}
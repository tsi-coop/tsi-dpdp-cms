package org.tsicoop.dpdpcms.service.v1; // Package changed as requested

import org.tsicoop.dpdpcms.util.EarlierConsentRules;
import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.ReconsentStore;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.util.ReusedId;
import org.tsicoop.dpdpcms.util.AppPurposes;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.CaptureMechanism;
import org.tsicoop.dpdpcms.util.ExpiryDates;
import org.tsicoop.dpdpcms.util.PrincipalLock;
import org.tsicoop.dpdpcms.util.PolicyBlock;
import org.tsicoop.dpdpcms.util.ConsentDates;
import org.tsicoop.dpdpcms.util.ConsentMerge;
import org.tsicoop.dpdpcms.util.GuardianActions;
import org.tsicoop.dpdpcms.util.Guardianship;
import org.tsicoop.dpdpcms.util.GuardianshipStore;
import org.tsicoop.dpdpcms.util.ConsentPurposes;
import org.tsicoop.dpdpcms.util.MinorConsentAudit;
import org.tsicoop.dpdpcms.util.MinorGuard;
import org.tsicoop.dpdpcms.util.ChildRestriction;
import org.tsicoop.dpdpcms.util.PurposeLifecycleRules;
import org.tsicoop.dpdpcms.util.WithdrawalImplications;
import org.tsicoop.dpdpcms.util.PolicyVersion;
import org.tsicoop.dpdpcms.util.StaffAction;
import org.tsicoop.dpdpcms.framework.*; // Assuming these framework classes are available
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;

import java.net.UnknownHostException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement; // For Statement.RETURN_GENERATED_KEYS
import java.sql.Timestamp;
import java.time.Instant;
import java.util.*;

/**
 * ConsentRecordService class for managing Data Principal consent records.
 * All operations are exposed via the POST method, using a '_func' attribute
 * in the JSON request body to specify the desired operation.
 *
 * This class serves as the backend service for the Consent Collection, Storage,
 * Validation, and Linking modules of the DPDP Consent Management System.
 *
 * NOTE ON DATABASE SCHEMA ASSUMPTIONS:
 * - Table is named 'consent_records'.
 * - Columns: id (UUID PK), user_id (VARCHAR), fiduciary_id (UUID), policy_id (VARCHAR),
 * policy_version (VARCHAR), timestamp (TIMESTAMPZ), jurisdiction (VARCHAR),
 * language_selected (VARCHAR), consent_status_general (VARCHAR),
 * consent_mechanism (VARCHAR), ip_address (INET), user_agent (TEXT),
 * data_point_consents (JSONB), is_active_consent (BOOLEAN), created_at (TIMESTAMPZ),
 * last_updated_at (TIMESTAMPZ).
 * - Assumes 'fiduciaries' and 'consent_policies' tables exist for FK references.
 * - Assumes 'users' table exists for created_by_user_id etc. in audit logs.
 */
public class Consent implements Action {

    /**
     * Handles all Consent Record Management operations via a single POST endpoint.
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
        String reason = null;
        UUID appId = null;
        UUID loginUserId = null;
        String serviceType = null;
        UUID serviceId = null;


        try {
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");
            String apiKey = req.getHeader("X-API-Key");
            String apiSecret = req.getHeader("X-API-Secret");
            // For Admin APIs
            loginUserId = InputProcessor.getAuthenticatedUserId(req);
            // For apps
            appId = new ApiKey().getAppId(apiKey,apiSecret);
            if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                serviceType = Constants.SERVICE_TYPE_PRINCIPAL;
            }
            else if(appId != null){
                serviceType = Constants.SERVICE_TYPE_APP;
                serviceId = appId;
            }
            else{
                serviceType = Constants.SERVICE_TYPE_DPO_CONSOLE;
                serviceId = loginUserId;
            }

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", req.getRequestURI());
                return;
            }

            // Extract common parameters for consent record operations
            String userId = (String) input.get("user_id"); // Data Principal's ID
            UUID fiduciaryId = null;
            String fiduciaryIdStr = input.get("fiduciary_id") != null ? (String) input.get("fiduciary_id") : null;
            // When called via PRINCIPAL JWT, fiduciary_id is stamped on request attributes by InterceptingFilter
            if (fiduciaryIdStr == null) {
                Object fidAttr = req.getAttribute("fiduciary_id");
                if (fidAttr != null) fiduciaryIdStr = fidAttr.toString();
            }
            // Fall back to API key lookup when fiduciary_id is still unresolved
            if (fiduciaryIdStr == null) {
                fiduciaryIdStr = new Fiduciary().getFiduciaryId(UUID.fromString(apiKey != null ? apiKey : "00000000-0000-0000-0000-000000000000"), apiSecret);
            }
            if (fiduciaryIdStr != null && !fiduciaryIdStr.isEmpty()) {
                try {
                    fiduciaryId = UUID.fromString(fiduciaryIdStr);
                } catch (IllegalArgumentException e) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'fiduciary_id' format.", req.getRequestURI());
                    return;
                }
            }

            // Security guard: when authenticated via PRINCIPAL JWT, enforce that user_id matches the token subject
            Boolean viaPrincipalJwt = (Boolean) req.getAttribute("auth_via_principal_jwt");
            if (Boolean.TRUE.equals(viaPrincipalJwt) && userId != null) {
                String principalUserId = (String) req.getAttribute("principal_user_id");
                if (!userId.equals(principalUserId)) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "User ID mismatch: token does not authorize access to the requested principal.", req.getRequestURI());
                    return;
                }
            }

            switch (func.toLowerCase()) {
                case "record_consent": // Used for initial grant, update, or withdrawal
                    String policyId = (String) input.get("policy_id");
                    String policyVersion = input.get("policy_version") != null ? ((String) input.get("policy_version")).trim() : "";
                    String timestampStr = (String) input.get("timestamp");
                    String jurisdiction = "IN";
                    String languageSelected = input.get("language_selected")!=null?(String) input.get("language_selected"):"en";
                    String consentStatusGeneral = "CONSENT_GIVEN";
                    String consentMechanism = "CONSENT_GIVEN";
                    // What the CMS itself observed: the client address (behind a trusted proxy if configured) and the
                    // User-Agent header. Whatever the calling system CLAIMS goes to client_metadata, kept separate.
                    String ipAddressStr = LoginRateLimiter.getClientIp(req);
                    String userAgent = req.getHeader("User-Agent");
                    JSONObject claimedClient = new JSONObject();
                    if (input.get("user_agent") != null) claimedClient.put("user_agent", input.get("user_agent"));
                    if (input.get("ip_address") != null) claimedClient.put("ip_address", input.get("ip_address"));
                    if (input.get("session_id") != null) claimedClient.put("session_id", input.get("session_id"));
                    String clientMetadataJson = claimedClient.isEmpty() ? null : claimedClient.toJSONString();
                    String recordedBy = Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))
                            ? Constants.SERVICE_TYPE_PRINCIPAL : Constants.SERVICE_TYPE_APP;
                    String captureMechanism = CaptureMechanism.of(
                            Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")), req.getHeader("X-API-Key") != null);
                    JSONArray dataPointConsents = (JSONArray) input.get("data_point_consents");
                    String verificationLogIdStr = (String) input.get("verification_log_id");
                    UUID verificationLogId = (verificationLogIdStr != null && !verificationLogIdStr.isEmpty()) ? UUID.fromString(verificationLogIdStr) : null;


                    // Basic validation
                    if (userId == null || userId.isEmpty()
                            || fiduciaryId == null
                            || policyId == null || policyId.isEmpty()
                            || dataPointConsents == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required fields for 'record_consent'.", req.getRequestURI());
                        return;
                    }

                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;

                    // Every entry must be an object with a data_point_id and a real true/false (this used to fail
                    // later with a 500 when consent_granted was missing).
                    String shapeProblem = consentShapeProblem(dataPointConsents);
                    if (shapeProblem != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid data_point_consents: " + shapeProblem, req.getRequestURI());
                        return;
                    }

                    // An App linked to purposes records only those, under the policy it is linked to.
                    List<AppPurposes.Link> appLinks = AppPurposes.links(AppPurposes.callingApp(req));
                    if (!appLinks.isEmpty()) {
                        AppPurposes.Link appLink = AppPurposes.forPolicy(appLinks, policyId);
                        if (appLink == null) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This App is not linked to policy '" + policyId + "'.", req.getRequestURI());
                            return;
                        }
                        List<String> outside = AppPurposes.notAllowed(appLink.purposes, dataPointConsents);
                        if (!outside.isEmpty()) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This App is not linked to these purposes: " + String.join(", ", outside) + ".", req.getRequestURI());
                            return;
                        }
                    }

                    // A closed purpose cannot be granted (declining it is always allowed).
                    List<String> closedGrants = PurposeLifecycleRules.closedGrants(getClosedPurposes(fiduciaryId), dataPointConsents);
                    if (!closedGrants.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "These purposes are closed and cannot be granted: " + String.join(", ", closedGrants) + ".", req.getRequestURI());
                        return;
                    }

                    // Consent is always stamped with the version of the policy that is ACTIVE now.
                    // A client that names a version (policy_version) must name that one; a blank
                    // or missing value means "the active version".
                    String activeVersion = PolicyVersion.resolveActive(policyId, fiduciaryId);
                    if (activeVersion == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Referenced policy (ID: " + policyId + ") not found, not active, or does not belong to fiduciary.", req.getRequestURI());
                        return;
                    }
                    if (!policyVersion.isEmpty() && !policyVersion.equals(activeVersion)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Policy version mismatch: consent was presented against version '" + policyVersion + "' but the active version of policy '" + policyId + "' is '" + activeVersion + "'. Re-fetch the active policy and ask the principal again.", req.getRequestURI());
                        return;
                    }
                    policyVersion = activeVersion;

                    // Check if policy exists (important for provenance)
                    JSONObject policy = getPolicy(policyId, policyVersion, fiduciaryId);
                    if (policy == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Referenced policy (ID: " + policyId + ", Version: " + policyVersion + ") not found or does not belong to fiduciary.", req.getRequestURI());
                        return;
                    }else{
                        // Real data errors are refused: an unknown or repeated purpose, a missing true/false, nothing at all.
                        // A purpose the request does not mention is fine: it was not asked about (and, below, an earlier choice stands).
                        List<String> dataProblems = ConsentPurposes.problems(policy, languageSelected, dataPointConsents);
                        if (!dataProblems.isEmpty()) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Consent not recorded: " + String.join("; ", dataProblems), req.getRequestURI());
                            return;
                        }
                        // For a linked App a purpose that does not rest on consent is information only: there is no choice to record.
                        if (!appLinks.isEmpty()) {
                            List<String> noChoice = LegalBasis.chosenAmong(LegalBasis.informationOnly(policy), dataPointConsents);
                            if (!noChoice.isEmpty()) {
                                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "These purposes do not rest on consent and take no choice: " + String.join(", ", noChoice) + ".", req.getRequestURI());
                                return;
                            }
                        }
                        String storedAge = getStoredAgeCategory(fiduciaryId, userId);
                        // DPDP s.9(3): a child is not tracked, monitored or targeted with ads, whatever the guardian says. A principal is a
                        // child if stored as a MINOR, declared one now, or answered for by a guardian (verification_log_id).
                        // A lawful guardian of a person with a disability does not make that person a child.
                        boolean minor = Constants.AGE_MINOR.equalsIgnoreCase(storedAge) || Boolean.TRUE.equals(input.get("is_minor"));
                        GuardianshipStore.State guardianship;
                        boolean[] ref; // is the reference the current guardian's, any lawful guardian's
                        PoolDB guardPool = new PoolDB(); Connection guardConn = guardPool.getConnection();
                        try {
                            guardianship = GuardianshipStore.load(guardConn, fiduciaryId, userId);
                            ref = GuardianshipStore.whose(guardConn, guardianship, fiduciaryId, userId, verificationLogIdStr);
                        } finally { guardPool.cleanup(null, null, guardConn); }
                        boolean declaredGuardian = !minor && Boolean.TRUE.equals(input.get("has_lawful_guardian")) && !Guardianship.VERIFIED.equals(guardianship.status);
                        // With their own sign-in, a child or a person with a lawful guardian may switch off, never on.
                        if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")) && (minor || declaredGuardian
                                || Guardianship.PENDING.equals(guardianship.status) || Guardianship.VERIFIED.equals(guardianship.status))) {
                            Set<String> held;
                            PoolDB heldPool = new PoolDB(); Connection heldConn = heldPool.getConnection();
                            try { held = GuardianshipStore.heldYes(heldConn, fiduciaryId, userId, policyId); } finally { heldPool.cleanup(null, null, heldConn); }
                            if (!Guardianship.dropHeldYes(dataPointConsents, held).isEmpty()) {
                                new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "OWN_CONSENT_REFUSED", "policy_id: " + policyId);
                                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Consent not recorded: " + Guardianship.OWN_SIGN_IN_PROBLEM + ".", req.getRequestURI());
                                return;
                            }
                            if (dataPointConsents.isEmpty()) {
                                OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "No change to record."); }});
                                return;
                            }
                        }
                        boolean grants = false;
                        for (Object o : dataPointConsents) grants |= Boolean.TRUE.equals(((JSONObject) o).get("consent_granted"));
                        String guardianProblem = Guardianship.recordProblem(declaredGuardian ? Guardianship.PENDING : guardianship.status, grants, ref[0], ref[1]);
                        if (guardianProblem != null) {
                            new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "GUARDIAN_CONSENT_REFUSED", "policy_id: " + policyId);
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Consent not recorded: " + guardianProblem + ".", req.getRequestURI());
                            return;
                        }
                        // Who gave a choice is the CMS's record, never the caller's claim.
                        for (Object o : dataPointConsents) {
                            ((JSONObject) o).remove(Guardianship.CONSENT_MARK);
                            if (ref[0]) ((JSONObject) o).put(Guardianship.CONSENT_MARK, verificationLogIdStr);
                        }
                        boolean child = minor || (verificationLogId != null && !ref[1]);
                        if (child) {
                            List<String> restricted = ChildRestriction.grantedAmong(ChildRestriction.restricted(policy), dataPointConsents);
                            if (!restricted.isEmpty()) {
                                new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "CHILD_RESTRICTED_REFUSED",
                                        "policy_id: " + policyId + ", purposes: " + String.join(", ", restricted));
                                OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Consent not recorded: these purposes involve tracking, behavioural monitoring or targeted advertising, which may not be done to a child (DPDP Act s.9(3)), even with a guardian's consent: " + String.join(", ", restricted) + ". Send them as not granted.", req.getRequestURI());
                                return;
                            }
                        }
                        // A minor's consent is accepted now; the guardian's verification may follow a few days later
                        // (record_parent_consent). Until it does the consent is noted in the audit log, and the Minor Consent Audit lists it.
                        String minorProblem = MinorGuard.problem(storedAge, hasVerifiedGuardianLog(verificationLogId, userId, fiduciaryId));
                        if (minorProblem != null) {
                            JSONObject warn = new JSONObject(); warn.put("problems", new JSONArray() {{ add(minorProblem); }}); warn.put("policy_id", policyId);
                            new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "CONSENT_CAPTURE_WARNING", warn.toJSONString());
                        }

                        // Dates, expiry and the earlier choices that stand are worked out inside the write transaction.
                        output = recordConsentToDb(userId, fiduciaryId, policyId, policyVersion, policy, jurisdiction, languageSelected,
                                consentStatusGeneral, consentMechanism, ipAddressStr, userAgent, dataPointConsents, appId, verificationLogId,
                                captureMechanism, clientMetadataJson);
                        // The application says this principal is a child whose guardian is not verified yet. This can only restrict:
                        // it never clears or downgrades a stored MINOR, and processing is refused until the guardian is verified.
                        if (Boolean.TRUE.equals(input.get("is_minor")) && markMinorPending(fiduciaryId, userId)) {
                            new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "MINOR_DECLARED_GUARDIAN_PENDING", "policy_id: " + policyId);
                        }
                        if (declaredGuardian && markGuardianPending(fiduciaryId, userId)) {
                            new Audit().logEventAsync(userId, fiduciaryId, recordedBy, appId, "GUARDIAN_DECLARED_VERIFICATION_PENDING", "policy_id: " + policyId);
                        }
                        OutputProcessor.send(res, HttpServletResponse.SC_CREATED, output);
                    }
                    break;
                case "load_earlier_consents":
                case "list_earlier_consent_loads": {
                    // Loading consents for a whole customer base is the DPO's decision, not an app's or an operator's.
                    if (!"DPO".equalsIgnoreCase(InputProcessor.getVerifiedRole(req))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only the DPO can load earlier consents.", req.getRequestURI());
                        return;
                    }
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    if (func.equalsIgnoreCase("list_earlier_consent_loads")) {
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, EarlierConsents.loads(fiduciaryId));
                        break;
                    }
                    String loadPolicyId = (String) input.get("policy_id");
                    String loadId = (String) input.get("load_id");
                    Object people = input.get("people");
                    if (loadPolicyId == null || loadPolicyId.isEmpty() || loadId == null || loadId.isEmpty() || loadId.length() > 64
                            || !(people instanceof JSONArray) || ((JSONArray) people).isEmpty() || ((JSONArray) people).size() > EarlierConsentRules.MAX_PEOPLE_PER_CALL) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id', 'load_id' and 'people' (1 to " + EarlierConsentRules.MAX_PEOPLE_PER_CALL + " of them) are required.", req.getRequestURI());
                        return;
                    }
                    String loadVersion = PolicyVersion.resolveActive(loadPolicyId, fiduciaryId);
                    JSONObject loadPolicy = loadVersion == null ? null : getPolicy(loadPolicyId, loadVersion, fiduciaryId);
                    if (loadPolicy == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Policy '" + loadPolicyId + "' is not live.", req.getRequestURI());
                        return;
                    }
                    String fileName = input.get("file_name") instanceof String ? (String) input.get("file_name") : "";
                    boolean dryRun = !Boolean.FALSE.equals(input.get("dry_run"));
                    JSONArray results = new EarlierConsents(fiduciaryId, loginUserId, loadPolicyId, loadVersion, loadPolicy, loadId,
                            fileName.length() > 200 ? fileName.substring(0, 200) : fileName, dryRun).process((JSONArray) people);
                    JSONObject loadOut = new JSONObject();
                    loadOut.put("dry_run", dryRun);
                    loadOut.put("results", results);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, loadOut);
                    break;
                }

                case "get_withdrawal_implications": {
                    // What withdrawing would mean, per purpose, from the policy the fiduciary published. Read-only.
                    String implPolicyId = (String) input.get("policy_id");
                    if (implPolicyId == null || implPolicyId.isEmpty() || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'policy_id' is required.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    String implVersion = PolicyVersion.resolveActive(implPolicyId, fiduciaryId);
                    JSONObject implPolicy = implVersion != null ? getPolicy(implPolicyId, implVersion, fiduciaryId) : null;
                    if (implPolicy == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No active policy with that id.", req.getRequestURI());
                        return;
                    }
                    List<String> wanted = new ArrayList<>();
                    Object ids = input.get("purpose_ids");
                    if (ids instanceof JSONArray) for (Object o : (JSONArray) ids) if (o != null) wanted.add(o.toString());
                    JSONObject implOut = new JSONObject();
                    implOut.put("policy_id", implPolicyId);
                    implOut.put("policy_version", implVersion);
                    implOut.put("implications", WithdrawalImplications.build(implPolicy, (String) input.get("language"), wanted, getClosedPurposes(fiduciaryId)));
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, implOut);
                    break;
                }
                case "record_parent_consent":
                    // Your application's statement that it verified a parent. With a principal's own token, anyone
                    // signed in could mark another person as a child.
                    if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "A guardian is recorded by your application, not with a principal's token.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    handleRecordParentalVerification(input, fiduciaryId, appId, res);
                    break;
                case "record_guardian_consent":
                    // Your application's statement that it checked the appointment. A principal's own token cannot make it.
                    if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "A guardian is recorded by your application, not with a principal's token.", req.getRequestURI());
                        return;
                    }
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'record_guardian_consent'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    handleRecordGuardianVerification(input, fiduciaryId, appId, req, res);
                    break;
                case "mark_adult":
                    // The CMS holds no date of birth, so your application says when a child turns 18.
                    if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "A child is marked as an adult by your application, not with a principal's token.", req.getRequestURI());
                        return;
                    }
                    if (fiduciaryId == null || userId == null || userId.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' and 'user_id' are required for 'mark_adult'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    // In the console only the DPO may, with a reason and the person's reference: it removes a child's protections.
                    boolean byStaff = req.getAttribute(InputProcessor.AUTH_TOKEN) != null;
                    if (byStaff && !"DPO".equalsIgnoreCase(InputProcessor.getVerifiedRole(req))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only the DPO can mark a child as an adult.", req.getRequestURI());
                        return;
                    }
                    JSONObject adultNote = staffNote(input, userId, fiduciaryId, loginUserId, req, res);
                    if (adultNote == REFUSED) return;
                    if (!markAdult(fiduciaryId, userId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "This person is not recorded as a child.", req.getRequestURI());
                        return;
                    }
                    if (adultNote == null) {
                        new Audit().logEventAsync(userId, fiduciaryId, Constants.SERVICE_TYPE_APP, appId, "PRINCIPAL_MARKED_ADULT", "no longer recorded as a child");
                    } else {
                        new Audit().logEventAsync(userId, fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "PRINCIPAL_MARKED_ADULT", adultNote.toJSONString());
                    }
                    JSONObject adultOut = new JSONObject();
                    adultOut.put("success", true);
                    if (adultNote != null) adultOut.put("reference", adultNote.get("reference"));
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, adultOut);
                    break;
                case "end_guardianship":
                    if (req.getAttribute(InputProcessor.AUTH_TOKEN) == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only console staff can end a guardianship.", req.getRequestURI());
                        return;
                    }
                    if (fiduciaryId == null || userId == null || userId.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' and 'user_id' are required for 'end_guardianship'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    handleEndGuardianship(input, userId, fiduciaryId, loginUserId, req, res);
                    break;
                case "get_active_consent":
                    if (userId == null || userId.isEmpty() || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'user_id' and 'fiduciary_id' are required for 'get_active_consent'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    String activeConsentPolicyId = (String) input.get("policy_id"); // optional - scope to a specific policy
                    Optional<JSONObject> activeConsentOptional = getActiveConsentFromDb(userId, fiduciaryId, activeConsentPolicyId);
                    if (activeConsentOptional.isPresent()) {
                        output = activeConsentOptional.get();
                        addReconsent(output, fiduciaryId, req);
                        String guardianshipNow = guardianshipStatus(fiduciaryId, userId);
                        if (guardianshipNow != null) output.put("guardianship_status", guardianshipNow);
                        String childStatus = childVerificationStatus(fiduciaryId, userId);
                        if (childStatus != null) output.put("guardian_verification_status", childStatus); // present only for a child
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    } else {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No active consent found for User ID '" + userId + "' and Fiduciary ID '" + fiduciaryId + "'.", req.getRequestURI());
                    }
                    break;
                case "get_consent_record_details":
                    String recordId = (String) input.get("record_id");
                    Optional<JSONObject> consentOptional = getConsentFromDb(UUID.fromString(recordId));
                    if (consentOptional.isPresent()) {
                        UUID recordFiduciaryId = consentOptional.get().get("fiduciary_id") != null
                                ? UUID.fromString((String) consentOptional.get().get("fiduciary_id")) : null;
                        if (rejectIfOperatorNotOwnFiduciary(recordFiduciaryId, req, res)) return;
                        String recordPrincipal = InputProcessor.getPrincipalSubject(req);
                        if (recordPrincipal != null && !recordPrincipal.equals(consentOptional.get().get("user_id"))) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "This consent record belongs to another data principal.", req.getRequestURI());
                            return;
                        }
                        output = consentOptional.get();
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    } else {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No active consent found for User ID '" + userId + "' and Fiduciary ID '" + fiduciaryId + "'.", req.getRequestURI());
                    }
                    break;

                case "list_consent_history":
                    if (userId == null || userId.isEmpty() || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'user_id' and 'fiduciary_id' are required for 'list_consent_history'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    int page = (input.get("page") instanceof Long) ? ((Long)input.get("page")).intValue() : 1;
                    int limit = (input.get("limit") instanceof Long) ? ((Long)input.get("limit")).intValue() : 10;
                    outputArray = listConsentHistoryFromDb(userId, fiduciaryId, page, limit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "list_principals": // Recent Data Principals, shown by default on the Principals screen
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'list_principals'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    int principalsLimit = (input.get("limit") instanceof Long) ? ((Long)input.get("limit")).intValue() : 20;
                    outputArray = listPrincipalsFromDb(fiduciaryId, principalsLimit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "minor_guardian_audit": // Guardian-reference audit for minors' consent (Principals screen)
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'minor_guardian_audit'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    int auditLimit = (input.get("limit") instanceof Long) ? Math.min(500, Math.max(1, ((Long) input.get("limit")).intValue())) : 100;
                    OutputProcessor.send(res, HttpServletResponse.SC_OK,
                            minorGuardianAudit(fiduciaryId, Boolean.TRUE.equals(input.get("active_only")), auditLimit));
                    break;

                case "link_user": // Used to link anonymous ID to authenticated ID
                    // It moves records between two IDs, so with a principal's own token anyone signed in could take or
                    // switch off another person's consent. Only your application or console staff may call it.
                    if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Accounts are linked by your application, not with a principal's token.", req.getRequestURI());
                        return;
                    }
                    String anonymousUserId = (String) input.get("anonymous_user_id");
                    String authenticatedUserId = (String) input.get("authenticated_user_id");
                    // age_category, guardian_id and verification_status used to be accepted here, which let any caller
                    // mark a principal ADULT or MINOR. They are ignored now: a minor is recorded only through
                    // record_parent_consent. The ignored fields are noted in the audit log.
                    boolean ignoredDeclared = input.get("age_category") != null || input.get("guardian_id") != null || input.get("verification_status") != null;

                    if (anonymousUserId == null || anonymousUserId.isEmpty() || authenticatedUserId == null || authenticatedUserId.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Both 'anonymous_user_id' and 'authenticated_user_id' are required for 'link_user'.", req.getRequestURI());
                        return;
                    }
                    if (anonymousUserId.equals(authenticatedUserId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Anonymous ID and Authenticated ID cannot be the same.", req.getRequestURI());
                        return;
                    }

                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    String linkRefusal = linkUserConsentRecords(anonymousUserId, authenticatedUserId, fiduciaryId, appId);
                    if (linkRefusal != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", linkRefusal, req.getRequestURI());
                        return;
                    }
                    if (ignoredDeclared) {
                        new Audit().logEventAsync(authenticatedUserId, fiduciaryId, Constants.SERVICE_TYPE_APP, appId, "LINK_USER_DECLARED_FIELDS_IGNORED",
                                "age_category/guardian_id/verification_status supplied to link_user were ignored");
                    }
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "User consent records linked successfully."); }});
                    break;

                case "validate_consent":
                    // --- Extract Validation Parameters from Body ---
                    userId = (String) input.get("user_id");
                    String requiredPurposeId = (String) input.get("required_purpose_id");

                    if (userId == null || fiduciaryId == null || requiredPurposeId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required parameters (user_id, fiduciary_id, required_purpose_id).", req.getRequestURI());
                        break;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;

                    // --- Execute Validation ---
                    JSONObject result = validateConsent(userId, fiduciaryIdStr, appId, requiredPurposeId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, result);
                    break;

                case "withdraw_consent":
                    userId = (String) input.get("user_id");
                    reason = (String) input.get("reason");
                    String withdrawPolicyId = (String) input.get("policy_id"); // optional - scope to a specific policy
                    JSONArray withdrawPurposeIds = (JSONArray) input.get("purpose_ids"); // optional - scope to specific purposes

                    if (userId == null || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required parameters (user_id, fiduciary_id) for withdrawal.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    if (rejectGuardianReference(input, fiduciaryId, userId, req, res)) return;
                    JSONObject withdrawNote = staffNote(input, userId, fiduciaryId, loginUserId, req, res);
                    if (withdrawNote == REFUSED) return;

                    result = withdrawConsent(userId, fiduciaryId, withdrawPolicyId, serviceType, serviceId, false, withdrawPurposeIds,
                            LoginRateLimiter.getClientIp(req), req.getHeader("User-Agent"),
                            CaptureMechanism.of(Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")), req.getHeader("X-API-Key") != null),
                            null, withdrawNote);
                    noteGuardian(GuardianActions.WITHDRAWAL, result, input);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, result);
                    break;

                case "erasure_request":
                    userId = (String) input.get("user_id");
                    reason = (String) input.get("reason");
                    String erasurePolicyId = (String) input.get("policy_id"); // optional - scope to a specific policy

                    if (userId == null || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required parameters (user_id, fiduciary_id) for withdrawal.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfOperatorNotOwnFiduciary(fiduciaryId, req, res)) return;
                    if (rejectGuardianReference(input, fiduciaryId, userId, req, res)) return;
                    if (Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")) && needsGuardian(fiduciaryId, userId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Erasure for this person has to be asked for by a parent or guardian, through the organisation. With your own sign-in you can withdraw consent.", req.getRequestURI());
                        return;
                    }
                    // An integration can only ask for erasure of someone this fiduciary actually holds consent for;
                    // otherwise it could create erasure records (and purge requests) for anyone it can name.
                    boolean erasureViaApiKey = req.getAttribute("auth_via_principal_jwt") == null && InputProcessor.getVerifiedRole(req) == null;
                    if (erasureViaApiKey && !hasConsentRecord(userId, fiduciaryId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No consent record exists for that principal.", req.getRequestURI());
                        return;
                    }

                    JSONObject erasureNote = staffNote(input, userId, fiduciaryId, loginUserId, req, res);
                    if (erasureNote == REFUSED) return;

                    result = withdrawConsent(userId, fiduciaryId, erasurePolicyId, serviceType, serviceId, true, null,
                            LoginRateLimiter.getClientIp(req), req.getHeader("User-Agent"),
                            CaptureMechanism.of(Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")), req.getHeader("X-API-Key") != null),
                            null, erasureNote);
                    noteGuardian(GuardianActions.ERASURE, result, input);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, result);
                    break;
                default:
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Unknown or unsupported '_func' value: " + func, req.getRequestURI());
                    break;
            }

        } catch (ReusedId.Refused e) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", e.getMessage(), req.getRequestURI());
        } catch (SQLException e) {
            System.err.println("[ERROR] Consent.service (SQL): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Database Error", "A database error occurred.", req.getRequestURI());
        } catch (ParseException e) {
            System.err.println("[ERROR] Consent.service (parse): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid request format.", req.getRequestURI());
        } catch (IllegalArgumentException e) {
            System.err.println("[ERROR] Consent.service (arg): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid input.", req.getRequestURI());
        } catch (UnknownHostException e) {
            System.err.println("[ERROR] Consent.service (host): " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid input.", req.getRequestURI());
        } catch (Exception e) {
            System.err.println("[ERROR] Consent.service: " + e);
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", "An internal error occurred.", req.getRequestURI());
        }
    }

    /** Returned by staffNote when it has already sent a refusal. */
    private static final JSONObject REFUSED = new JSONObject();

    /**
     * For a withdrawal, erasure or marking as adult by console staff: checks the written reason and the reference, which must be a grievance
     * or rights request of this principal at this fiduciary. Returns what goes into the audit entry; null when the caller is
     * not console staff (the person or an App); REFUSED when a 400 has been sent.
     */
    private JSONObject staffNote(JSONObject input, String userId, UUID fiduciaryId, UUID loginUserId,
                                 HttpServletRequest req, HttpServletResponse res) throws SQLException {
        if (req.getAttribute(InputProcessor.AUTH_TOKEN) == null) return null;
        String reason = (String) input.get("reason");
        String reference = StaffAction.reference((String) input.get("reference"));
        String problem = StaffAction.problem(reason, reference);
        if (problem == null) {
            String sql = StaffAction.isGrievance(reference)
                    ? "SELECT 1 FROM grievances WHERE reference_number = ? AND user_id = ? AND fiduciary_id = ?"
                    : "SELECT 1 FROM rights_requests WHERE reference_number = ? AND user_id = ? AND fiduciary_id = ?";
            PoolDB pool = new PoolDB();
            Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
            try {
                conn = pool.getConnection();
                ps = conn.prepareStatement(sql);
                ps.setString(1, reference); ps.setString(2, userId); ps.setObject(3, fiduciaryId);
                rs = ps.executeQuery();
                if (!rs.next()) problem = "Reference " + reference + " is not a grievance or rights request of this principal.";
            } finally { pool.cleanup(rs, ps, conn); }
        }
        if (problem != null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", problem, req.getRequestURI());
            return REFUSED;
        }
        JSONObject note = new JSONObject();
        note.put("reason", reason.trim());
        note.put("reference", reference);
        note.put("acted_by", loginUserId != null ? loginUserId.toString() : null);
        note.put("acted_by_role", InputProcessor.getVerifiedRole(req));
        return note;
    }

    private boolean hasConsentRecord(String userId, UUID fiduciaryId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT 1 FROM consent_records WHERE user_id = ? AND fiduciary_id = ? LIMIT 1");
            ps.setString(1, userId); ps.setObject(2, fiduciaryId);
            rs = ps.executeQuery();
            return rs.next();
        } finally { pool.cleanup(rs, ps, conn); }
    }

    /** Purposes the DPO has closed for this fiduciary. */
    Set<String> getClosedPurposes(UUID fiduciaryId) throws SQLException {
        Set<String> closed = new HashSet<>();
        if (fiduciaryId == null) return closed;
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT purpose_id FROM purpose_states WHERE fiduciary_id = ? AND state = 'CLOSED'");
            ps.setObject(1, fiduciaryId);
            rs = ps.executeQuery();
            while (rs.next()) closed.add(rs.getString(1));
        } finally { pool.cleanup(rs, ps, conn); }
        return closed;
    }

    /** Null if every entry is an object with a string data_point_id and a boolean consent_granted. */
    private static String consentShapeProblem(JSONArray consents) {
        for (Object o : consents) {
            if (!(o instanceof JSONObject)) return "each entry must be an object";
            JSONObject c = (JSONObject) o;
            if (!(c.get("data_point_id") instanceof String) || ((String) c.get("data_point_id")).isEmpty()) return "every entry needs a data_point_id";
            if (!(c.get("consent_granted") instanceof Boolean)) return "'" + c.get("data_point_id") + "' needs consent_granted true or false";
        }
        return null;
    }

    /** The age category the CMS has stored for this principal (only a recorded guardian verification sets MINOR). */
    private String getStoredAgeCategory(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT age_category FROM data_principal WHERE fiduciary_id = ? AND user_id = ?");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId);
            rs = ps.executeQuery();
            return rs.next() ? rs.getString(1) : null;
        } finally { pool.cleanup(rs, ps, conn); }
    }

    /** Records the principal as a MINOR with the guardian's verification PENDING. True if this changed anything. Never touches an existing MINOR. */
    private boolean markMinorPending(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("UPDATE data_principal SET age_category = 'MINOR', verification_status = 'PENDING' WHERE fiduciary_id = ? AND user_id = ? AND age_category IS DISTINCT FROM 'MINOR'");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId);
            return ps.executeUpdate() > 0;
        } finally { pool.cleanup(null, ps, conn); }
    }

    /** The child has turned 18. Consent already given stays until the person changes it. False if not recorded as a child. */
    private boolean markAdult(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("UPDATE data_principal SET age_category = 'ADULT' WHERE fiduciary_id = ? AND user_id = ? AND age_category = 'MINOR'");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId);
            return ps.executeUpdate() > 0;
        } finally { pool.cleanup(null, ps, conn); }
    }

    /** True if the log exists, is for this child at this fiduciary and carries a verification time. */
    private boolean hasVerifiedGuardianLog(UUID logId, String userId, UUID fiduciaryId) throws SQLException {
        if (logId == null) return false;
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT 1 FROM parental_verification_logs WHERE id = ? AND child_principal_id = ? AND fiduciary_id = ? AND verified_at IS NOT NULL");
            ps.setObject(1, logId); ps.setString(2, userId); ps.setObject(3, fiduciaryId);
            rs = ps.executeQuery();
            return rs.next();
        } finally { pool.cleanup(rs, ps, conn); }
    }

    /** Same pseudonymisation as consent records use for the observed client address. */
    private static String hashIp(String ip) {
        try { return new LookupHasher().hashData(ip != null ? ip : "0.0.0.0"); }
        catch (Exception ignored) { return ip; } // TSI_LOOKUP_SALT not set or SHA-256 unavailable: store as observed
    }

    private void handleRecordParentalVerification(JSONObject input, UUID fiduciaryId, UUID appId, HttpServletResponse res) throws SQLException {
        String childId = (String) input.get("child_principal_id");
        String guardianId = (String) input.get("guardian_principal_id");
        String mechanism = (String) input.get("verification_mechanism");
        String provider = (String) input.get("provider_name");
        String refId = (String) input.get("verification_ref_id");
        Object proofObj = input.get("proof_metadata");
        String proofMetadata = (proofObj instanceof JSONObject) ? ((JSONObject) proofObj).toJSONString() : (String) proofObj;
        if (childId == null || childId.isEmpty() || guardianId == null || guardianId.isEmpty() || childId.equals(guardianId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'child_principal_id' and a different 'guardian_principal_id' are required.", "");
            return;
        }
        String held = guardianshipStatus(fiduciaryId, childId);
        if (Guardianship.PENDING.equals(held) || Guardianship.VERIFIED.equals(held)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "This person is recorded as having a lawful guardian, not as a child. The DPO can end that guardianship first.", "");
            return;
        }
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        UUID logId = null;

        String sql = "INSERT INTO parental_verification_logs (id, child_principal_id, guardian_principal_id, verification_mechanism, provider_name, verification_ref_id, proof_metadata, fiduciary_id) " +
                "VALUES (uuid_generate_v4(), ?, ?, ?, ?, ?, ?::jsonb, ?) RETURNING id";
        // A recorded guardian verification is the ONLY thing that marks a principal as a minor. It is stored
        // server-side, so later consent for this child is judged on this record, not on what a caller declares.
        String flagSql = "INSERT INTO data_principal (user_id, fiduciary_id, age_category, guardian_id, verification_status) VALUES (?, ?, ?, ?, 'VERIFIED') " +
                "ON CONFLICT (user_id, fiduciary_id) DO UPDATE SET age_category = EXCLUDED.age_category, guardian_id = EXCLUDED.guardian_id, verification_status = 'VERIFIED'";

        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, childId);
            pstmt.setString(2, guardianId);
            pstmt.setString(3, mechanism);
            pstmt.setString(4, provider);
            pstmt.setString(5, refId);
            pstmt.setString(6, proofMetadata != null ? proofMetadata : "{}");
            pstmt.setObject(7, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                logId = (UUID) rs.getObject(1);
            }
            try (PreparedStatement flag = conn.prepareStatement(flagSql)) {
                flag.setString(1, childId);
                flag.setObject(2, fiduciaryId);
                flag.setString(3, Constants.AGE_MINOR);
                flag.setString(4, guardianId);
                flag.executeUpdate();
            }
            conn.commit();
        } catch (Exception e) {
            logId = null;
            if (conn != null) { try { conn.rollback(); } catch (SQLException ignored) { } }
            System.err.println("[ERROR] Consent.recordParentalVerification: " + e);
        } finally {
            pool.cleanup(rs,pstmt,conn);
        }

        if (logId != null){
            JSONObject auditContext = new JSONObject();
            auditContext.put("action", Constants.ACTION_PARENTAL_CONSENT);
            auditContext.put("principal", childId);
            auditContext.put("guardian", guardianId);
            // The proof itself stays in parental_verification_logs, where it can be erased. The audit log is
            // append-only, so it carries only a pointer to that row, never the proof.
            auditContext.put("verification_log_id", logId.toString());
            auditContext.put("verification_mechanism", mechanism);
            new Audit().logEventAsync(childId, fiduciaryId, Constants.SERVICE_TYPE_APP, appId , Constants.ACTION_PARENTAL_CONSENT, auditContext.toJSONString());

            JSONObject out = new JSONObject();
            out.put("success", true);
            out.put("verification_log_id", logId.toString());
            OutputProcessor.send(res, HttpServletResponse.SC_CREATED, out);
        }else{
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Parental Consent Failed","");
        }
    }

    /** 400 if a parent's or guardian's verification is named that does not fit this person. */
    private boolean rejectGuardianReference(JSONObject input, UUID fiduciaryId, String userId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        String problem;
        PoolDB pool = new PoolDB(); Connection conn = pool.getConnection();
        try {
            problem = GuardianActions.problem(conn, Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt")), fiduciaryId, userId,
                    (String) input.get(GuardianActions.FIELD));
        } finally { pool.cleanup(null, null, conn); }
        if (problem != null) OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", problem + ".", req.getRequestURI());
        return problem != null;
    }

    private void noteGuardian(String action, JSONObject result, JSONObject input) throws SQLException {
        if (result == null || !Boolean.TRUE.equals(result.get("success"))) return;
        PoolDB pool = new PoolDB(); Connection conn = pool.getConnection();
        try { GuardianActions.record(conn, action, result.get("record_id"), (String) input.get(GuardianActions.FIELD)); }
        finally { pool.cleanup(null, null, conn); }
    }

    private boolean needsGuardian(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = pool.getConnection();
        try { return GuardianshipStore.needsGuardian(conn, fiduciaryId, userId); } finally { pool.cleanup(null, null, conn); }
    }

    /** For a child: PENDING or VERIFIED. Null for anyone else. */
    private String childVerificationStatus(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; ResultSet rs = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("SELECT verification_status FROM data_principal WHERE fiduciary_id = ? AND user_id = ? AND age_category = 'MINOR'");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId);
            rs = ps.executeQuery();
            if (!rs.next()) return null;
            return "VERIFIED".equalsIgnoreCase(rs.getString(1)) ? "VERIFIED" : "PENDING";
        } finally { pool.cleanup(rs, ps, conn); }
    }

    private String guardianshipStatus(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = pool.getConnection();
        try { return GuardianshipStore.load(conn, fiduciaryId, userId).status; } finally { pool.cleanup(null, null, conn); }
    }

    /** The application says this person has a lawful guardian not verified yet. This can only restrict. */
    private boolean markGuardianPending(UUID fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("UPDATE data_principal SET guardianship_status = 'PENDING', guardianship_valid_until = NULL WHERE fiduciary_id = ? AND user_id = ? " +
                    "AND age_category IS DISTINCT FROM 'MINOR' AND guardianship_status IS DISTINCT FROM 'PENDING' " +
                    "AND (guardianship_status IS DISTINCT FROM 'VERIFIED' OR guardianship_valid_until < ?)");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId); ps.setObject(3, java.time.LocalDate.now());
            return ps.executeUpdate() > 0;
        } finally { pool.cleanup(null, ps, conn); }
    }

    private void handleRecordGuardianVerification(JSONObject input, UUID fiduciaryId, UUID appId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        String principalId = trimmed(input.get("principal_id"));
        String guardianId = trimmed(input.get("guardian_principal_id"));
        String mechanism = trimmed(input.get("verification_mechanism"));
        String authority = trimmed(input.get("appointing_authority"));
        String orderReference = trimmed(input.get("order_reference"));
        java.time.LocalDate today = java.time.LocalDate.now();
        java.time.LocalDate orderDate = null, validUntil = null;
        String problem = null;
        try {
            if (trimmed(input.get("order_date")) != null) orderDate = java.time.LocalDate.parse(trimmed(input.get("order_date")));
            if (trimmed(input.get("valid_until")) != null) validUntil = java.time.LocalDate.parse(trimmed(input.get("valid_until")));
        } catch (java.time.format.DateTimeParseException e) {
            problem = "'order_date' and 'valid_until' are dates, written as YYYY-MM-DD.";
        }
        if (problem == null) {
            if (principalId == null || guardianId == null || principalId.equals(guardianId)) problem = "'principal_id' and a different 'guardian_principal_id' are required.";
            else if (mechanism == null) problem = "'verification_mechanism' is required.";
            else if (authority == null || !Guardianship.AUTHORITIES.contains(authority)) problem = "'appointing_authority' must be COURT, DESIGNATED_AUTHORITY or LOCAL_LEVEL_COMMITTEE.";
            else if (orderReference == null || orderDate == null) problem = "'order_reference' and 'order_date' of the appointment are required.";
            else if (orderDate.isAfter(today)) problem = "'order_date' cannot be in the future.";
            else if (validUntil != null && validUntil.isBefore(today)) problem = "'valid_until' has passed, so this appointment no longer applies.";
        }
        if (problem != null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", problem, req.getRequestURI());
            return;
        }
        if (Constants.AGE_MINOR.equalsIgnoreCase(getStoredAgeCategory(fiduciaryId, principalId))) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "This person is recorded as a child. Use record_parent_consent: the rules for children apply.", req.getRequestURI());
            return;
        }

        Object proof = input.get("proof_metadata");
        PoolDB pool = new PoolDB(); Connection conn = null; UUID logId = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            try (PreparedStatement p = conn.prepareStatement("INSERT INTO parental_verification_logs (id, child_principal_id, guardian_principal_id, verification_mechanism, " +
                    "provider_name, verification_ref_id, proof_metadata, fiduciary_id, relationship, appointing_authority, order_reference, order_date, valid_until) " +
                    "VALUES (uuid_generate_v4(), ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?) RETURNING id")) {
                p.setString(1, principalId); p.setString(2, guardianId); p.setString(3, mechanism);
                p.setString(4, trimmed(input.get("provider_name"))); p.setString(5, trimmed(input.get("verification_ref_id")));
                p.setString(6, proof instanceof JSONObject ? ((JSONObject) proof).toJSONString() : "{}");
                p.setObject(7, fiduciaryId); p.setString(8, Guardianship.LAWFUL_GUARDIAN); p.setString(9, authority);
                p.setString(10, orderReference); p.setObject(11, orderDate); p.setObject(12, validUntil);
                try (ResultSet r = p.executeQuery()) { if (r.next()) logId = (UUID) r.getObject(1); }
            }
            // guardianship_ended_at is kept: consent given under an earlier guardianship stays ended.
            try (PreparedStatement p = conn.prepareStatement("INSERT INTO data_principal (user_id, fiduciary_id, guardian_id, guardianship_status, guardianship_valid_until) " +
                    "VALUES (?, ?, ?, 'VERIFIED', ?) ON CONFLICT (user_id, fiduciary_id) DO UPDATE SET guardian_id = EXCLUDED.guardian_id, " +
                    "guardianship_status = 'VERIFIED', guardianship_valid_until = EXCLUDED.guardianship_valid_until")) {
                p.setString(1, principalId); p.setObject(2, fiduciaryId); p.setString(3, guardianId); p.setObject(4, validUntil);
                p.executeUpdate();
            }
            conn.commit();
        } catch (SQLException e) {
            if (conn != null) conn.rollback();
            throw e;
        } finally {
            pool.cleanup(null, null, conn);
        }

        // A pointer only: the order reference and proof stay in the verification row, not in the append-only log.
        JSONObject context = new JSONObject();
        context.put("principal", principalId);
        context.put("guardian", guardianId);
        context.put("verification_log_id", logId.toString());
        context.put("appointing_authority", authority);
        new Audit().logEventAsync(principalId, fiduciaryId, Constants.SERVICE_TYPE_APP, appId, "GUARDIAN_VERIFIED", context.toJSONString());

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("verification_log_id", logId.toString());
        OutputProcessor.send(res, HttpServletResponse.SC_CREATED, out);
    }

    private void handleEndGuardianship(JSONObject input, String userId, UUID fiduciaryId, UUID loginUserId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        String reason = trimmed(input.get("reason"));
        if (reason == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'reason' is required.", req.getRequestURI());
            return;
        }
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement ps = null; int changed;
        try {
            conn = pool.getConnection();
            ps = conn.prepareStatement("UPDATE data_principal SET guardianship_status = 'ENDED', guardianship_ended_at = NOW() " +
                    "WHERE fiduciary_id = ? AND user_id = ? AND guardianship_status IN ('PENDING', 'VERIFIED')");
            ps.setObject(1, fiduciaryId); ps.setString(2, userId);
            changed = ps.executeUpdate();
        } finally { pool.cleanup(null, ps, conn); }
        if (changed == 0) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "No guardianship is on record for this person.", req.getRequestURI());
            return;
        }
        JSONObject context = new JSONObject();
        context.put("principal", userId);
        context.put("reason", reason);
        context.put("operator_id", loginUserId == null ? null : loginUserId.toString());
        new Audit().logEventAsync(userId, fiduciaryId, Constants.SERVICE_TYPE_APP, null, "GUARDIANSHIP_ENDED", context.toJSONString());
        OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); }});
    }

    private static String trimmed(Object o) {
        String s = o instanceof String ? ((String) o).trim() : null;
        return s == null || s.isEmpty() ? null : s;
    }

    /**
     * Implements the core consent validation logic, checking credentials, status, and granular permissions.
     * * @param userId The Data Principal's ID.
     * @param fiduciaryId The Data Fiduciary ID owning the record.
     * @param requiredPurposeId The specific purpose ID being checked.
     * @return JSONObject containing the validation result (success: boolean, consent_granted: boolean).
     * @throws SQLException
     */
    /** The purpose's type in the policy's active version, or in the version of the record if that no longer declares it. */
    /** The purpose as the policy in effect describes it: the live version, else the version of the record; null if neither has it. */
    private static JSONObject purposeInEffect(Connection conn, UUID fiduciaryId, String policyId, String recordVersion, String purposeId) throws Exception {
        try (PreparedStatement p = conn.prepareStatement("SELECT policy_content::text FROM consent_policies WHERE id = ? AND fiduciary_id = ? " +
                "AND (status = 'ACTIVE' OR version = ?) ORDER BY (status = 'ACTIVE') DESC, effective_date DESC")) {
            p.setString(1, policyId);
            p.setObject(2, fiduciaryId);
            p.setString(3, recordVersion);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    JSONObject purpose = PolicyBlock.purpose(PolicyBlock.of((JSONObject) new JSONParser().parse(r.getString(1)), null), purposeId);
                    if (purpose != null) return purpose;
                }
            }
        }
        return null;
    }

    private JSONObject validateConsent(String userId, String fiduciaryId, UUID appId, String requiredPurposeId) throws Exception {

        JSONObject result = new JSONObject();
        result.put("success", false);
        result.put("consent_granted", false);
        Connection conn = null;
        PoolDB pool = new PoolDB();
        Boolean granted = null;

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);

            // --- STEP 3: RETRIEVE ACTIVE CONSENT RECORD ---
                String capturedPolicyId = null;
                String capturedPolicyVersion = null;
                String sqlConsent = "SELECT data_point_consents, is_active_consent, created_at, policy_id, policy_version FROM consent_records " +
                    "WHERE user_id = ? AND fiduciary_id = ? " +
                    "ORDER BY created_at DESC LIMIT 1";

                try (PreparedStatement pstmt = conn.prepareStatement(sqlConsent)) {
                    pstmt.setString(1, userId);
                    pstmt.setObject(2, UUID.fromString(fiduciaryId)); // Cast string to UUID for DB

                    try (ResultSet rs = pstmt.executeQuery()) {
                        if (!rs.next()) {
                            result.put("message", "No active consent record found for this principal.");
                            return result;
                        }

                        // --- STEP 4: CHECK GRANULAR CONSENT ---

                        boolean active= rs.getBoolean("is_active_consent");
                        String consentsJson = rs.getString("data_point_consents");
                        capturedPolicyId = rs.getString("policy_id");
                        capturedPolicyVersion = rs.getString("policy_version");

                        if (!active) {
                            result.put("message", "Consent record exists but is INACTIVE/REVOKED.");
                            return result;
                        }

                        // Parse the JSONB data point consents
                        JSONParser parser = new JSONParser();
                        JSONArray granularConsents = (JSONArray) parser.parse(consentsJson);
                        Iterator<JSONObject> it = granularConsents.iterator();
                        JSONObject consent = null;
                        String purposeId = null;
                        String expiryStr = null;
                        Instant expiryinstant = null;
                        Timestamp expiry = null;
                        Timestamp now = null;

                        while(it.hasNext()) {
                            consent = (JSONObject) it.next();
                            // Check if the specific required purpose ID is present and set to TRUE
                            purposeId = (String)consent.get("data_point_id");
                            // Exact match, like recording consent and closing a purpose: a mis-cased ID must not
                            // find the consent while missing the purpose's rules (child block, legal basis).
                            if(purposeId.equals(requiredPurposeId)) {
                                granted = (Boolean) consent.get("consent_granted");
                                // This purpose's own expiry only (it used to carry over from the previous data point). A
                                // date alone is accepted, and an expiry that cannot be read counts as expired.
                                if (ExpiryDates.isExpired((String) consent.get("consent_expiry"), Instant.now())) {
                                    granted = false;
                                }
                                if (granted != null && granted) break;
                            }
                        }

                        JSONObject inEffect = purposeInEffect(conn, UUID.fromString(fiduciaryId), capturedPolicyId, capturedPolicyVersion, requiredPurposeId);
                        // A child's consent counts for processing only once the guardian is verified (DPDP s.9), and never for
                        // tracking, behavioural monitoring or targeted advertising (s.9(3)), even if it was given before.
                        if (Boolean.TRUE.equals(granted)) {
                            try (PreparedStatement mp = conn.prepareStatement("SELECT age_category, verification_status FROM data_principal WHERE fiduciary_id = ? AND user_id = ?")) {
                                mp.setObject(1, UUID.fromString(fiduciaryId)); mp.setString(2, userId);
                                try (ResultSet mr = mp.executeQuery()) {
                                    boolean child = mr.next() && Constants.AGE_MINOR.equalsIgnoreCase(mr.getString(1));
                                    if (child && ChildRestriction.isRestricted(inEffect)) {
                                        granted = false;
                                        result.put("reason", ChildRestriction.REASON);
                                        result.put("message", "This principal is a child and this purpose involves tracking, behavioural monitoring or targeted advertising (DPDP Act s.9(3)). Do not process, whatever consent was recorded.");
                                    } else if (child && !"VERIFIED".equalsIgnoreCase(mr.getString(2))) {
                                        granted = false;
                                        result.put("reason", "GUARDIAN_VERIFICATION_PENDING");
                                        result.put("message", "Consent is recorded, but this principal is a minor and the guardian's verification is pending. Do not process until it is verified.");
                                        // Not logged as a validation: that table records which apps processed a principal's data (erasure uses it).
                                    }
                                }
                            }
                        }

                        // A person with a lawful guardian: only the guardian's consent counts, and only while the guardianship lasts.
                        if (Boolean.TRUE.equals(granted)) {
                            GuardianshipStore.State state = GuardianshipStore.load(conn, UUID.fromString(fiduciaryId), userId);
                            if (state.status != null) {
                                Object mark = consent.get(Guardianship.CONSENT_MARK);
                                boolean[] by = GuardianshipStore.whose(conn, state, UUID.fromString(fiduciaryId), userId, mark == null ? null : mark.toString());
                                String reason = Guardianship.processingReason(state.status, by[0], by[1]);
                                if (reason != null) {
                                    granted = false;
                                    result.put("reason", reason);
                                    result.put("message", Guardianship.REASON_PENDING.equals(reason) ? "The guardian's verification is pending. Do not process until it is verified."
                                            : Guardianship.REASON_ENDED.equals(reason) ? "A guardian gave this consent and the guardianship has ended. Do not process; ask the person."
                                            : "This person has a lawful guardian and the guardian has not given this consent. Do not process.");
                                }
                            }
                        }

                        // Processing that does not rest on consent must not be gated on it, whatever an earlier record says.
                        if (inEffect != null && !LegalBasis.isConsent(inEffect)) {
                            granted = false;
                            result.put("reason", "NOT_CONSENT_BASED");
                            result.put("message", "This purpose does not rest on consent, so consent for it is never reported as granted.");
                        }

                        // Tells the caller that the notice has changed since this answer, so it should ask again. Only a signal: the
                        // answer above stands until the principal gives a new one.
                        try {
                            JSONObject again = ReconsentStore.forRecord(UUID.fromString(fiduciaryId), capturedPolicyId, granularConsents,
                                    capturedPolicyVersion, java.util.Collections.singletonList(requiredPurposeId), getClosedPurposes(UUID.fromString(fiduciaryId)));
                            if (again != null) {
                                JSONArray needs = (JSONArray) again.get("needs_answer");
                                boolean needed = !needs.isEmpty();
                                result.put("reconsent_needed", needed);
                                result.put("active_policy_version", again.get("active_policy_version"));
                                if (needed) {
                                    result.put("reconsent_why", ((JSONObject) needs.get(0)).get("why"));
                                    if (again.get("ask_again_reason") != null) result.put("ask_again_reason", again.get("ask_again_reason"));
                                }
                            }
                        } catch (SQLException e) {
                            System.err.println("validate_consent: re-consent check skipped: " + e.getMessage());
                        }

                        if (Boolean.TRUE.equals(granted)) {
                            result.put("success", true);
                            result.put("consent_granted", true);
                            result.put("message", "Consent granted for purpose: " + requiredPurposeId);

                            logConsentValidations(conn, UUID.fromString(fiduciaryId), appId, userId, requiredPurposeId, "VALID");
                            flagCES(conn, UUID.fromString(fiduciaryId), userId); // do a sanity run
                        }
                    }
                conn.commit();
            }
        } catch (Exception e) {
            // Log detailed SQL error internally
            System.err.println("SQL Error in validateConsent: " + e.getMessage());
            result.put("message", "Internal error during database lookup.");
            throw e;
        } finally {
            pool.cleanup(null,null,conn);
        }

        JSONObject auditContext = new JSONObject();
        auditContext.put("action", Constants.ACTION_CONSENT_VALIDATION);
        auditContext.put("principal", userId);
        auditContext.put("purpose", requiredPurposeId);
        if (granted != null && granted) {
            auditContext.put("status", Constants.VALIDATION_SUCCESS);
            new Audit().logEventAsync(userId, UUID.fromString(fiduciaryId), Constants.SERVICE_TYPE_APP, appId , "CONSENT_VALIDATED", auditContext.toJSONString());
        } else {
            auditContext.put("status", Constants.VALIDATION_FAILED);
            new Audit().logEventAsync(userId, UUID.fromString(fiduciaryId), Constants.SERVICE_TYPE_APP, appId , "CONSENT_DENIED", auditContext.toJSONString());
        }
        return result;
    }

    /**
     * Registers/refreshes the data_principal record for a user so the CES batch job
     * (which enumerates principals from this table) picks them up on its next run.
     * Resetting last_ces_run to NULL forces a fresh evaluation of the latest consent action.
     */
    private void upsertDataPrincipal(Connection conn, UUID fiduciaryId, String userId, String lastConsentMechanism) throws SQLException {
        String sql = "INSERT INTO data_principal (user_id, fiduciary_id, last_consent_mechanism, last_ces_run) " +
                "VALUES (?, ?, ?, NULL) " +
                "ON CONFLICT (user_id, fiduciary_id) DO UPDATE SET " +
                "last_consent_mechanism = EXCLUDED.last_consent_mechanism, last_ces_run = NULL";
        try (PreparedStatement stmt = conn.prepareStatement(sql)) {
            stmt.setString(1, userId);
            stmt.setObject(2, fiduciaryId);
            stmt.setString(3, lastConsentMechanism);
            stmt.executeUpdate();
        }
    }

    private void logConsentValidations(Connection conn, UUID fiduciaryId, UUID appId, String userId, String purpose_id, String status) throws SQLException{
        // Upsert Data Principal Record
        String upsertDataPrincipalSql = "INSERT INTO consent_validations (fiduciary_id,app_id,user_id,purpose_id,status) VALUES (?,?,?,?,?)";
        PreparedStatement stmt = conn.prepareStatement(upsertDataPrincipalSql);
        stmt.setObject(1, fiduciaryId);
        stmt.setObject(2, appId);
        stmt.setString(3, userId);
        stmt.setObject(4, purpose_id);
        stmt.setObject(5, status);
        stmt.executeUpdate();
    }

    private void flagCES(Connection conn, UUID fiduciaryId, String userId) throws SQLException{
        // Upsert Data Principal Record
        String upsertDataPrincipalSql = "update data_principal set last_ces_run=null where fiduciary_id=? and user_id=?";
        PreparedStatement stmt = conn.prepareStatement(upsertDataPrincipalSql);
        stmt.setObject(1, fiduciaryId);
        stmt.setString(2, userId);
        stmt.executeUpdate();
    }

    /**
     * The withdrawal itself, on the caller's transaction, which it locks for this principal: the principal's latest record
     * is replaced by one with the purposes denied. A partial withdrawal changes only the purposes named and leaves the
     * record active; otherwise every purpose is denied and the record is left inactive. The caller commits.
     *
     * @param purposeIds  the purposes of a partial withdrawal; ignored for erasure
     * @param switchedOff purposes to mark as switched off one by one, or null
     * @return the new record, or null if the principal has none to withdraw from
     */
    Written withdrawOn(Connection conn, String userId, UUID fiduciaryId, String scopedPolicyId, boolean erasure, JSONArray purposeIds,
                       String clientIp, String userAgent, String captureMechanism, String language, UUID appId, String origin,
                       java.util.Set<String> switchedOff) throws SQLException {
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        String action = erasure ? Constants.ACTION_ERASURE_REQUEST : Constants.ACTION_CONSENT_WITHDRAWN;

        // --- 1. Find the most-recent consent record, optionally scoped to a specific policy ---
        String sqlSelectActive;
        if (scopedPolicyId != null && !scopedPolicyId.isEmpty()) {
            sqlSelectActive = "SELECT id, policy_id, policy_version, data_point_consents, created_at FROM consent_records " +
                    "WHERE user_id = ? AND fiduciary_id = ? AND policy_id = ? ORDER BY timestamp DESC LIMIT 1";
        } else {
            sqlSelectActive = "SELECT id, policy_id, policy_version, data_point_consents, created_at FROM consent_records " +
                    "WHERE user_id = ? AND fiduciary_id = ? ORDER BY timestamp DESC LIMIT 1";
        }

        try {
            PrincipalLock.acquire(conn, fiduciaryId, userId);

            // A. Select current active record details
            pstmt = conn.prepareStatement(sqlSelectActive);
            pstmt.setString(1, userId);
            pstmt.setObject(2, fiduciaryId);
            if (scopedPolicyId != null && !scopedPolicyId.isEmpty()) {
                pstmt.setString(3, scopedPolicyId);
            }
            rs = pstmt.executeQuery();

            if (!rs.next()) return null;

            UUID oldRecordId = UUID.fromString(rs.getString("id"));
            String policyId = rs.getString("policy_id");
            String policyVersion = rs.getString("policy_version");
            // Cast JSONB string back to JSONObject
            JSONArray currentConsents = (JSONArray) new JSONParser().parse(rs.getString("data_point_consents"));
            Instant recordedAt = rs.getTimestamp("created_at").toInstant();

            // --- 2. Deactivate Old Record ---
            String sqlDeactivate = "UPDATE consent_records SET is_active_consent = FALSE, last_updated_at = NOW() WHERE id = ?";
            pstmt.close();
            pstmt = conn.prepareStatement(sqlDeactivate);
            pstmt.setObject(1, oldRecordId);
            pstmt.executeUpdate();

            // --- 3. Determine New (Denied) Consents ---

            boolean partialWithdrawal = !erasure && purposeIds != null && !purposeIds.isEmpty();
            // A partial withdrawal changes only the purposes named and leaves the record active; a full withdrawal or
            // erasure denies every purpose and leaves it inactive.
            java.util.Set<String> toWithdraw = null;
            if (partialWithdrawal) {
                toWithdraw = new java.util.HashSet<>();
                for (Object pid : purposeIds) toWithdraw.add(pid.toString());
            }
            boolean newIsActive = partialWithdrawal;
            currentConsents = deny(currentConsents, recordedAt, toWithdraw, policyContent(conn, policyId, policyVersion, fiduciaryId), action);
            if (switchedOff != null) {
                for (Object o : currentConsents) {
                    JSONObject e = (JSONObject) o;
                    if (switchedOff.contains(e.get("data_point_id"))) e.put(ConsentMerge.SWITCHED_OFF, true);
                }
            }

            // --- 4. Insert New WITHDRAWN Record (Immutability/Provenance) ---
            UUID ropaEntryId = resolveRopaEntryId(conn, fiduciaryId, policyId);
            String sqlInsertNew = "INSERT INTO consent_records (id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, consent_status_general, consent_mechanism, data_point_consents, is_active_consent, created_at,language_selected,ip_address,ropa_entry_id,user_agent,capture_mechanism,supersedes_record_id,app_id,origin) " +
                    "VALUES (uuid_generate_v4(), ?, ?, ?, ?, clock_timestamp(), 'IN', ?, ?, ?::jsonb, ?, clock_timestamp(), ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id";

            pstmt.close();
            pstmt = conn.prepareStatement(sqlInsertNew, Statement.RETURN_GENERATED_KEYS);
            int i = 1;
            pstmt.setString(i++, userId);
            pstmt.setObject(i++, fiduciaryId);
            pstmt.setString(i++, policyId);
            pstmt.setString(i++, policyVersion);
            pstmt.setString(i++, action);
            pstmt.setString(i++, action);
            pstmt.setString(i++, currentConsents.toJSONString());
            pstmt.setBoolean(i++, newIsActive);
            pstmt.setString(i++, language);
            pstmt.setString(i++, hashIp(clientIp));          // the address the CMS observed for this withdrawal
            pstmt.setObject(i++, ropaEntryId);
            pstmt.setString(i++, userAgent);
            pstmt.setString(i++, captureMechanism);
            pstmt.setObject(i++, oldRecordId);               // links the withdrawal to the consent it replaces
            pstmt.setObject(i++, appId, java.sql.Types.OTHER);
            pstmt.setString(i, origin);

            if (pstmt.executeUpdate() == 0) {
                throw new SQLException("Creating withdrawal record failed.");
            }

            // Register/refresh the data_principal record so the CES batch job picks this principal up
            // (resets last_ces_run to NULL, ensuring the new WITHDRAWN/ERASURE_REQUEST record is evaluated)
            upsertDataPrincipal(conn, fiduciaryId, userId, action);

            try (ResultSet newRs = pstmt.getGeneratedKeys()) {
                if (!newRs.next()) throw new SQLException("Creating withdrawal record failed.");
                return new Written((UUID) newRs.getObject(1), currentConsents);
            }
        } catch (ParseException e) {
            throw new SQLException("Unreadable data_point_consents", e);
        } finally {
            close(rs, pstmt);
        }
    }

    /**
     * Implements the core logic for Data Principal withdrawal of consent.
     * 1. Deactivates the currently active consent record.
     * 2. Creates a new record with all non-mandatory purposes set to DENIED (false).
     * 3. Triggers downstream purge instructions.
     *
     * @param userId The Data Principal's ID.
     * @param fiduciaryId The Data Fiduciary ID.
     * @return JSONObject indicating success.
     * @throws SQLException
     */
    JSONObject withdrawConsent(String userId, UUID fiduciaryId, String scopedPolicyId,
                                       String serviceType, UUID serviceId, boolean erasure, JSONArray purposeIds,
                                       String clientIp, String userAgent, String captureMechanism) throws SQLException {
        return withdrawConsent(userId, fiduciaryId, scopedPolicyId, serviceType, serviceId, erasure, purposeIds,
                clientIp, userAgent, captureMechanism, null, null);
    }

    /**
     * Withdraws ONE purpose for a principal on the system's initiative (the DPO closed the purpose). It goes through
     * the same path as a principal's own partial withdrawal, so history is chained, the retention timer for the purpose
     * starts and the purge machinery takes over; only the capture mechanism and the notification differ.
     */
    JSONObject withdrawPurposeBySystem(String userId, UUID fiduciaryId, String policyId, String purposeId,
                                       String serviceType, UUID serviceId) throws SQLException {
        JSONArray ids = new JSONArray();
        ids.add(purposeId);
        return withdrawConsent(userId, fiduciaryId, policyId, serviceType, serviceId, false, ids,
                "0.0.0.0", "CMS purpose lifecycle", "PURPOSE_CLOSED", Constants.NOTIF_PURPOSE_CLOSED, null);
    }

    private JSONObject withdrawConsent(String userId, UUID fiduciaryId, String scopedPolicyId,
                                       String serviceType, UUID serviceId, boolean erasure, JSONArray purposeIds,
                                       String clientIp, String userAgent, String captureMechanism, String notificationType,
                                       JSONObject staffNote) throws SQLException {
        Connection conn = null;
        PoolDB pool = new PoolDB();
        String action = Constants.ACTION_CONSENT_WITHDRAWN;
        JSONObject result = null;

        if(erasure)
            action = Constants.ACTION_ERASURE_REQUEST;

        JSONArray currentConsents = null;

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false); // Start transaction

            Written written = withdrawOn(conn, userId, fiduciaryId, scopedPolicyId, erasure, purposeIds, clientIp, userAgent,
                    captureMechanism, "en", Constants.SERVICE_TYPE_APP.equals(serviceType) ? serviceId : null, null, null);
            if (written == null) {
                conn.rollback();
                return new JSONObject() {{ put("success", false); put("message", "No consent record found for withdrawal."); }};
            }
            currentConsents = written.entries;

            // The audit entry is saved with the record: both or neither. It names the record, for the nightly record check,
            // and for console staff keeps their reason, the person's reference and who acted.
            JSONObject wrapped = staffNote == null ? new JSONObject() : new JSONObject(staffNote);
            wrapped.put("consent_record_id", written.id.toString());
            wrapped.put("consents", currentConsents);
            new Audit().logWithin(conn, userId, fiduciaryId, serviceType, serviceId,
                    erasure ? Constants.ACTION_ERASURE_REQUEST : Constants.ACTION_CONSENT_WITHDRAWN, wrapped.toJSONString());

            // --- 5. Commit Transaction ---
            conn.commit();

            UUID finalNewRecordId = written.id;
            result =  new JSONObject();
            result.put("success", true);
            if(erasure)
                result.put("message", "Erasure initiated successfully.");
            else
                result.put("message", "Consent successfully withdrawn and recorded.");
            result.put("record_id", finalNewRecordId.toString());
            result.put("action", action);
            if (staffNote != null) result.put("reference", staffNote.get("reference"));

            try {
                String notifType = notificationType != null ? notificationType : (erasure ? Constants.NOTIF_ERASURE_REQUESTED : Constants.NOTIF_WITHDRAWAL_ACK);
                new CESService().insertNotification("PRINCIPAL", userId, fiduciaryId.toString(), notifType);
            } catch (SQLException e) {
                e.printStackTrace(); // Notification failure must not fail the withdrawal/erasure operation
            }
        } catch (Exception e) {
            if (conn != null) conn.rollback();
            System.err.println("SQL Error during withdrawal: " + e.getMessage());
            return new JSONObject() {{
                put("success", false);
                put("message", "Withdrawal/erasure could not be processed due to an internal error.");
            }};
        } finally {
            if (conn != null) conn.setAutoCommit(true);
            pool.cleanup(null, null, conn);
        }

        // The CMS's own copies: free text and files are cleared, the opaque ID stays as proof (see ErasureScrub).
        if (erasure && result != null && Boolean.TRUE.equals(result.get("success"))) org.tsicoop.dpdpcms.util.ErasureScrub.runIfErased(fiduciaryId, userId);
        return result;
    }

    /**
     * The entries of a record after purposes are denied.
     * @param only the purposes to deny, or null for all; the others are returned as they were
     */
    @SuppressWarnings("unchecked")
    static JSONArray deny(JSONArray stored, Instant recordedAt, java.util.Set<String> only, JSONObject policy, String action) {
        JSONArray previous = ConsentDates.completed(stored, recordedAt);
        JSONArray changing = new JSONArray();
        JSONArray out = new JSONArray();
        for (Object o : previous) {
            JSONObject e = new JSONObject();
            e.putAll((JSONObject) o);
            if (only == null || only.contains(e.get("data_point_id"))) {
                e.put("consent_granted", false);
                changing.add(e);
            }
            out.add(e);
        }
        ConsentDates.apply(changing, previous, PolicyBlock.of(policy, null), action, Instant.now());
        return out;
    }

    /** The content of one policy version, whatever its status now: a record keeps referring to the version it was given under. */
    static JSONObject policyContent(Connection conn, String policyId, String version, UUID fiduciaryId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT policy_content FROM consent_policies WHERE id = ? AND version = ? AND fiduciary_id = ?")) {
            p.setString(1, policyId);
            p.setString(2, version);
            p.setObject(3, fiduciaryId);
            try (ResultSet r = p.executeQuery()) {
                return r.next() ? (JSONObject) new JSONParser().parse(r.getString(1)) : null;
            } catch (ParseException e) {
                throw new SQLException("Unreadable content of policy " + policyId + " " + version, e);
            }
        }
    }

    private static final class PriorRecord {
        String id, policyVersion; JSONArray consents; boolean active; Instant createdAt;
    }

    /** The principal's most recent record under this policy, active or not. */
    private PriorRecord latestRecord(Connection conn, String userId, UUID fiduciaryId, String policyId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT id, policy_version, data_point_consents, is_active_consent, created_at " +
                "FROM consent_records WHERE user_id = ? AND fiduciary_id = ? AND policy_id = ? ORDER BY is_active_consent DESC, created_at DESC LIMIT 1")) {
            p.setString(1, userId);
            p.setObject(2, fiduciaryId);
            p.setString(3, policyId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return null;
                PriorRecord out = new PriorRecord();
                out.id = r.getString(1);
                out.policyVersion = r.getString(2);
                out.consents = (JSONArray) new JSONParser().parse(r.getString(3));
                out.active = r.getBoolean(4);
                out.createdAt = r.getTimestamp(5).toInstant();
                return out;
            } catch (ParseException e) {
                throw new SQLException("Unreadable data_point_consents", e);
            }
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
        if (!"POST".equalsIgnoreCase(method)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST method is supported for Consent Record Management operations.", req.getRequestURI());
            return false;
        }
        return InputProcessor.validate(req, res); // This validates content-type and basic body parsing
    }

    // --- Helper Methods for Consent Record Management ---

    /**
     * Blocks a non-ADMIN DPO/Operator from accessing consent data for a fiduciary other
     * than their own. No-op for calls that aren't operator-JWT-authenticated at all
     * (client API-key calls and PRINCIPAL JWT calls have their own separate scoping and
     * are left untouched here) and for ADMIN, who is unrestricted.
     * Returns true (and sends a 403) if blocked; caller must return immediately.
     */
    private boolean rejectIfOperatorNotOwnFiduciary(UUID fiduciaryId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        // Operators, API keys and principal tokens are all held to their own fiduciary
        // (an API-key or principal caller has no role, which used to bypass this check).
        if (InputProcessor.callerOwns(req, fiduciaryId)) {
            return false;
        }
        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only access consent data for your own fiduciary.", req.getRequestURI());
        return true;
    }

    /** Looks up the fiduciary_id an operator account is bound to (null for ADMIN accounts). */
    private UUID getCallerFiduciaryId(UUID operatorId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT fiduciary_id FROM operators WHERE id = ?");
            pstmt.setObject(1, operatorId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                return (UUID) rs.getObject("fiduciary_id");
            }
            return null;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    /**
     * Checks if a specific policy version exists for a fiduciary.
     * (Ideally, this would be an API call to PolicyService in a microservices 5)
     * Package-private (not private) so Wallet.java can reuse it for wallet-initiated consent grants.
     */
    JSONObject  getPolicy(String policyId, String version, UUID fiduciaryId) throws Exception {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        JSONObject retval = null;
        String sql = "SELECT policy_content FROM consent_policies WHERE id = ? AND version = ? AND fiduciary_id = ? AND status = 'ACTIVE'";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            pstmt.setObject(3, fiduciaryId);
            rs = pstmt.executeQuery();
            if(rs.next()){
                retval = (JSONObject) new JSONParser().parse(rs.getString("policy_content"));
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return retval;
    }

    /**
     * Closes statements of work done on a caller's connection. (Not PoolDB.cleanup: constructing a PoolDB borrows a
     * connection of its own.)
     */
    private static void close(AutoCloseable... resources) {
        for (AutoCloseable r : resources) {
            if (r == null) continue;
            try { r.close(); } catch (Exception e) { e.printStackTrace(); }
        }
    }

    /** A record just written. */
    static final class Written {
        final UUID id; final JSONArray entries;
        Written(UUID id, JSONArray entries) { this.id = id; this.entries = entries; }
    }

    /**
     * Writes the next record on the caller's transaction, which it locks for this principal. The caller commits, and
     * rolls back on any exception.
     * @param origin the web address a widget record came from, else null
     * @throws ReusedId.Refused if the ID holds current consent under another active policy
     */
    Written recordOn(Connection conn, String userId, UUID fiduciaryId, String policyId, String policyVersion, JSONObject policy,
                     String jurisdiction, String languageSelected, String consentStatusGeneral, String consentMechanism,
                     String ipAddress, String userAgent, JSONArray requested, UUID appId, UUID verificationLogId,
                     String captureMechanism, String clientMetadataJson, String origin) throws SQLException {
        return recordOn(conn, userId, fiduciaryId, policyId, policyVersion, policy, jurisdiction, languageSelected, consentStatusGeneral,
                consentMechanism, ipAddress, userAgent, requested, appId, verificationLogId, captureMechanism, clientMetadataJson, origin, Map.of());
    }

    /** @param collectedSince see {@link ConsentDates#apply}: for choices copied from a visitor */
    Written recordOn(Connection conn, String userId, UUID fiduciaryId, String policyId, String policyVersion, JSONObject policy,
                     String jurisdiction, String languageSelected, String consentStatusGeneral, String consentMechanism,
                     String ipAddress, String userAgent, JSONArray requested, UUID appId, UUID verificationLogId,
                     String captureMechanism, String clientMetadataJson, String origin, Map<Object, String> collectedSince) throws SQLException {
        PreparedStatement pstmtDeactivate = null;
        PreparedStatement pstmtInsert = null;
        ResultSet rs = null;
        String deactivateSql = "UPDATE consent_records SET is_active_consent = FALSE, last_updated_at = NOW() WHERE user_id = ? AND fiduciary_id = ? AND is_active_consent = TRUE RETURNING id";
        String insertSql = "INSERT INTO consent_records (id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, user_agent, data_point_consents, is_active_consent, created_at, last_updated_at, verification_log_id, ropa_entry_id, capture_mechanism, client_metadata, supersedes_record_id, app_id, origin) VALUES (uuid_generate_v4(), ?, ?, ?, ?, clock_timestamp(), ?, ?, ?, ?, ?, ?, ?::jsonb, TRUE, clock_timestamp(), clock_timestamp(), ?, ?, ?, ?::jsonb, ?, ?, ?) RETURNING id";

        try {
            PrincipalLock.acquire(conn, fiduciaryId, userId);
            Instant now = Instant.now();
            String elsewhere = ReusedId.heldElsewhere(conn, fiduciaryId, userId, policyId);
            if (elsewhere != null) throw new ReusedId.Refused(elsewhere);
            // Where a choice came from is the CMS's record, never the caller's claim.
            for (Object o : requested) {
                ((JSONObject) o).remove(ConsentMerge.CARRIED_FROM);
                ((JSONObject) o).remove(ConsentMerge.GIVEN_UNDER);
            }
            PriorRecord prior = latestRecord(conn, userId, fiduciaryId, policyId);
            JSONArray previous = prior == null ? new JSONArray() : ConsentDates.completed(prior.consents, prior.createdAt);
            ConsentDates.apply(requested, previous, PolicyBlock.of(policy, languageSelected), Constants.ACTION_CONSENT_GIVEN, now, collectedSince);
            keepSwitchedOff(requested, previous);
            JSONArray dataPointConsents = prior == null || !prior.active ? requested
                    : ConsentMerge.merge(previous, requested, ConsentPurposes.declaredPurposes(policy, languageSelected), prior.id, prior.policyVersion);

            // 1. Deactivate previous active consent for this user and fiduciary
            pstmtDeactivate = conn.prepareStatement(deactivateSql);
            pstmtDeactivate.setString(1, userId);
            pstmtDeactivate.setObject(2, fiduciaryId);
            UUID supersededId = null; // the record this one replaces (history is a chain, never overwritten)
            try (ResultSet prev = pstmtDeactivate.executeQuery()) {
                if (prev.next()) supersededId = (UUID) prev.getObject(1);
            }

            // 2. Insert the NEW consent record - hash IP before storage
            String storedIp = ipAddress;
            try {
                storedIp = new LookupHasher().hashData(ipAddress != null ? ipAddress : "0.0.0.0");
            } catch (Exception ignored) {
                // TSI_LOOKUP_SALT not set or SHA-256 unavailable - store original
            }

            UUID ropaEntryId = resolveRopaEntryId(conn, fiduciaryId, policyId);
            pstmtInsert = conn.prepareStatement(insertSql, Statement.RETURN_GENERATED_KEYS);
            pstmtInsert.setString(1, userId);
            pstmtInsert.setObject(2, fiduciaryId);
            pstmtInsert.setString(3, policyId);
            pstmtInsert.setString(4, policyVersion);
            pstmtInsert.setString(5, jurisdiction);
            pstmtInsert.setString(6, languageSelected);
            pstmtInsert.setString(7, consentStatusGeneral);
            pstmtInsert.setString(8, consentMechanism);
            pstmtInsert.setString(9, storedIp);
            pstmtInsert.setString(10, userAgent);
            pstmtInsert.setString(11, dataPointConsents.toJSONString());
            pstmtInsert.setObject(12, verificationLogId);
            pstmtInsert.setObject(13, ropaEntryId);
            pstmtInsert.setString(14, captureMechanism);
            pstmtInsert.setString(15, clientMetadataJson);
            pstmtInsert.setObject(16, supersededId);
            pstmtInsert.setObject(17, appId);
            pstmtInsert.setString(18, origin);

            int affectedRows = pstmtInsert.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Recording consent failed, no rows affected.");
            }

            // Register/refresh the data_principal record so the CES batch job picks this principal up
            upsertDataPrincipal(conn, fiduciaryId, userId, consentMechanism);

            rs = pstmtInsert.getGeneratedKeys();
            if (!rs.next()) throw new SQLException("Recording consent failed, no ID obtained.");
            return new Written(UUID.fromString(rs.getString(1)), dataPointConsents);
        } finally {
            close(rs, pstmtInsert, pstmtDeactivate);
        }
    }

    /** The mark on a "no" stays until the purpose is switched on again. */
    @SuppressWarnings("unchecked")
    private static void keepSwitchedOff(JSONArray requested, JSONArray previous) {
        java.util.Set<Object> marked = new java.util.HashSet<>();
        for (Object o : previous) {
            JSONObject e = (JSONObject) o;
            if (!Boolean.TRUE.equals(e.get("consent_granted")) && Boolean.TRUE.equals(e.get(ConsentMerge.SWITCHED_OFF))) marked.add(e.get("data_point_id"));
        }
        for (Object o : requested) {
            JSONObject e = (JSONObject) o;
            if (!Boolean.TRUE.equals(e.get("consent_granted")) && marked.contains(e.get("data_point_id"))) e.put(ConsentMerge.SWITCHED_OFF, true);
        }
    }

    /**
     * Records a new consent decision or updates an existing one by deactivating old and inserting new.
     * This ensures consent provenance. Choices the request does not mention are kept from the principal's active record
     * for this policy, and each purpose gets its dates and expiry (see ConsentDates).
     * Package-private (not private) so Wallet.java can reuse it for wallet-initiated consent grants,
     * keeping CES/ROPA registration (upsertDataPrincipal, resolveRopaEntryId) in one place.
     * @throws SQLException if a database access error occurs.
     */
    JSONObject recordConsentToDb(String userId, UUID fiduciaryId, String policyId, String policyVersion, JSONObject policy,
                                         String jurisdiction, String languageSelected,
                                         String consentStatusGeneral, String consentMechanism,
                                         String ipAddress, String userAgent, JSONArray requested,
                                         UUID appId, UUID verificationLogId,
                                         String captureMechanism, String clientMetadataJson) throws SQLException {
        JSONObject output = new JSONObject();
        Connection conn = null;
        PoolDB pool = new PoolDB();
        boolean recorded = false;
        Written written;
        JSONArray dataPointConsents;
        for (Object o : requested) {
            JSONObject e = (JSONObject) o;
            // An application may say that the person turned this one purpose off themselves; on a "yes" it means nothing.
            if (!Boolean.TRUE.equals(e.get(ConsentMerge.SWITCHED_OFF)) || !Boolean.FALSE.equals(e.get("consent_granted"))) e.remove(ConsentMerge.SWITCHED_OFF);
            for (String key : new String[]{ConsentMerge.TRANSFERRED_FROM, ConsentMerge.GIVEN_ON_POLICY, ConsentMerge.GIVEN_ON_VERSION, ConsentMerge.GIVEN_IN_LANGUAGE}) e.remove(key);
        }

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false); // Start transaction

            written = recordOn(conn, userId, fiduciaryId, policyId, policyVersion, policy, jurisdiction, languageSelected,
                    consentStatusGeneral, consentMechanism, ipAddress, userAgent, requested, appId, verificationLogId,
                    captureMechanism, clientMetadataJson, null);
            dataPointConsents = written.entries;
            output.put("consent_record_id", written.id.toString());
            output.put("user_id", userId);
            output.put("purposes_carried_over", (long) ConsentMerge.carried(dataPointConsents));
            output.put("sync_token", JWTUtil.generateSyncToken(userId, fiduciaryId.toString()));
            output.put("message", "Consent recorded successfully.");

            // The audit entry is saved with the record: both or neither.
            JSONObject auditContext = new JSONObject();
            auditContext.put("policy_id", policyId);
            auditContext.put("policy_version", policyVersion);
            auditContext.put("consent_record_id", written.id.toString());
            auditContext.put("data_point_consents", dataPointConsents);
            if (captureMechanism != null) auditContext.put("capture_mechanism", captureMechanism);
            new Audit().logWithin(conn, userId, fiduciaryId,
                    CaptureMechanism.PRINCIPAL_PORTAL.equals(captureMechanism) ? Constants.SERVICE_TYPE_PRINCIPAL : Constants.SERVICE_TYPE_APP,
                    appId, "CONSENT_GIVEN", auditContext.toJSONString());

            conn.commit(); // Commit transaction

            recorded = true;
        } catch (SQLException | ReusedId.Refused e) {
            if (conn != null) {
                try {
                    conn.rollback();
                } catch (SQLException ex) {
                    ex.printStackTrace();
                }
            }
            throw e;
        } finally {
            pool.cleanup(null, null, conn);
        }

        if(recorded){
            try {
                new CESService().insertNotification("PRINCIPAL", userId, fiduciaryId.toString(), Constants.NOTIF_CONSENT_GIVEN);
            } catch (SQLException e) {
                e.printStackTrace(); // Notification failure must not fail the consent operation
            }
        }
        return new JSONObject() {{ put("success", true); put("data", output); }};
    }

    /**
     * Retrieves the active consent record for a given user and fiduciary.
     * @return An Optional containing the consent record JSONObject if found, otherwise empty.
     * @throws SQLException if a database access error occurs.
     */
    private UUID resolveRopaEntryId(Connection conn, UUID fiduciaryId, String policyId) {
        String sql = "SELECT id FROM ropa_entries WHERE fiduciary_id = ? AND linked_policy_ids @> ?::jsonb AND status = 'active' LIMIT 1";
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, "[\"" + policyId + "\"]");
            rs = pstmt.executeQuery();
            return rs.next() ? (UUID) rs.getObject(1) : null;
        } catch (Exception e) {
            return null;
        } finally {
            try { if (rs != null) rs.close(); } catch (Exception ignored) {}
            try { if (pstmt != null) pstmt.close(); } catch (Exception ignored) {}
        }
    }

    /**
     * Tells a calling App which of its purposes need an answer under the policy's active version: all consent purposes
     * for an App that is not linked. Nothing is added for console users and the principal's own portal.
     */
    @SuppressWarnings("unchecked")
    private void addReconsent(JSONObject record, UUID fiduciaryId, HttpServletRequest req) throws SQLException {
        UUID caller = AppPurposes.callingApp(req);
        if (caller == null || !fiduciaryId.equals(InputProcessor.getCallerFiduciaryId(req))) return;
        String policyId = (String) record.get("policy_id");
        List<AppPurposes.Link> links = AppPurposes.links(caller);
        AppPurposes.Link link = AppPurposes.forPolicy(links, policyId);
        if (!links.isEmpty() && link == null) return;
        JSONObject reconsent = ReconsentStore.forRecord(fiduciaryId, policyId, (JSONArray) record.get("data_point_consents"),
                (String) record.get("policy_version"), link == null ? null : link.purposes, getClosedPurposes(fiduciaryId));
        if (reconsent != null) record.put("reconsent", reconsent);
    }

    private Optional<JSONObject> getActiveConsentFromDb(String userId, UUID fiduciaryId, String policyId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, user_agent, data_point_consents, is_active_consent, capture_mechanism, origin, source_record_id FROM consent_records WHERE user_id = ? AND fiduciary_id = ? AND is_active_consent = TRUE";
        if (policyId != null && !policyId.isEmpty()) {
            sql += " AND policy_id = ?";
        }
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, userId);
            pstmt.setObject(2, fiduciaryId);
            if (policyId != null && !policyId.isEmpty()) {
                pstmt.setString(3, policyId);
            }
            rs = pstmt.executeQuery();
            if (rs.next()) {
                JSONObject consent = new JSONObject();
                consent.put("id", rs.getString("id"));
                consent.put("user_id", rs.getString("user_id"));
                consent.put("fiduciary_id", rs.getString("fiduciary_id"));
                consent.put("policy_id", rs.getString("policy_id"));
                consent.put("policy_version", rs.getString("policy_version"));
                consent.put("timestamp", rs.getTimestamp("timestamp").toInstant().toString());
                consent.put("jurisdiction", rs.getString("jurisdiction"));
                consent.put("language_selected", rs.getString("language_selected"));
                consent.put("consent_status_general", rs.getString("consent_status_general"));
                consent.put("consent_mechanism", rs.getString("consent_mechanism"));
                consent.put("capture_mechanism", rs.getString("capture_mechanism"));
                consent.put("origin", rs.getString("origin"));
                consent.put("source_record_id", rs.getString("source_record_id"));
                consent.put("ip_address", rs.getString("ip_address")); // INET is read as String
                consent.put("user_agent", rs.getString("user_agent"));
                consent.put("data_point_consents", new JSONParser().parse(rs.getString("data_point_consents"))); // Parse JSONB
                consent.put("is_active_consent", rs.getBoolean("is_active_consent"));
                return Optional.of(consent);
            }
        } catch (ParseException e) {
            throw new SQLException("Failed to parse data_point_consents JSON from DB: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return Optional.empty();
    }

    /**
     * Retrieves the active consent record for a given user and fiduciary.
     * @return An Optional containing the consent record JSONObject if found, otherwise empty.
     * @throws SQLException if a database access error occurs.
     */
    private Optional<JSONObject> getConsentFromDb(UUID recordId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT cr.id, cr.user_id, cr.fiduciary_id, cr.policy_id, cr.policy_version, cr.timestamp, " +
                "cr.jurisdiction, cr.language_selected, cr.consent_status_general, cr.consent_mechanism, cr.capture_mechanism, cr.origin, cr.source_record_id, " +
                "cr.ip_address, cr.user_agent, cr.data_point_consents, cr.is_active_consent, " +
                "cr.ropa_entry_id, re.activity_name AS ropa_activity_name " +
                "FROM consent_records cr " +
                "LEFT JOIN ropa_entries re ON re.id = cr.ropa_entry_id " +
                "WHERE cr.id = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, recordId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                JSONObject consent = new JSONObject();
                consent.put("id", rs.getString("id"));
                consent.put("user_id", rs.getString("user_id"));
                consent.put("fiduciary_id", rs.getString("fiduciary_id"));
                consent.put("policy_id", rs.getString("policy_id"));
                consent.put("policy_version", rs.getString("policy_version"));
                consent.put("timestamp", rs.getTimestamp("timestamp").toInstant().toString());
                consent.put("jurisdiction", rs.getString("jurisdiction"));
                consent.put("language_selected", rs.getString("language_selected"));
                consent.put("consent_status_general", rs.getString("consent_status_general"));
                consent.put("consent_mechanism", rs.getString("consent_mechanism"));
                consent.put("capture_mechanism", rs.getString("capture_mechanism"));
                consent.put("origin", rs.getString("origin"));
                consent.put("source_record_id", rs.getString("source_record_id"));
                consent.put("ip_address", rs.getString("ip_address")); // INET is read as String
                consent.put("user_agent", rs.getString("user_agent"));
                consent.put("data_point_consents", new JSONParser().parse(rs.getString("data_point_consents"))); // Parse JSONB
                consent.put("is_active_consent", rs.getBoolean("is_active_consent"));
                Object ropaId = rs.getObject("ropa_entry_id");
                consent.put("ropa_entry_id", ropaId != null ? ropaId.toString() : null);
                consent.put("ropa_activity_name", rs.getString("ropa_activity_name"));
                return Optional.of(consent);
            }
        } catch (ParseException e) {
            throw new SQLException("Failed to parse data_point_consents JSON from DB: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return Optional.empty();
    }


    /**
     * Retrieves a list of consent records for a given user and fiduciary (history).
     * @return JSONArray of consent record JSONObjects.
     * @throws SQLException if a database access error occurs.
     */
    private JSONArray listConsentHistoryFromDb(String userId, UUID fiduciaryId, int page, int limit) throws SQLException {
        JSONArray historyArray = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        StringBuilder sqlBuilder = new StringBuilder("SELECT id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, user_agent, data_point_consents, is_active_consent, capture_mechanism, origin, source_record_id FROM consent_records WHERE user_id = ? AND fiduciary_id = ? ORDER BY timestamp DESC LIMIT ? OFFSET ?");
        List<Object> params = new ArrayList<>();
        params.add(userId);
        params.add(fiduciaryId);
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
                JSONObject consent = new JSONObject();
                consent.put("id", rs.getString("id"));
                consent.put("user_id", rs.getString("user_id"));
                consent.put("fiduciary_id", rs.getString("fiduciary_id"));
                consent.put("policy_id", rs.getString("policy_id"));
                consent.put("policy_version", rs.getString("policy_version"));
                consent.put("timestamp", rs.getTimestamp("timestamp").toInstant().toString());
                consent.put("jurisdiction", rs.getString("jurisdiction"));
                consent.put("language_selected", rs.getString("language_selected"));
                consent.put("consent_status_general", rs.getString("consent_status_general"));
                consent.put("consent_mechanism", rs.getString("consent_mechanism"));
                consent.put("capture_mechanism", rs.getString("capture_mechanism"));
                consent.put("origin", rs.getString("origin"));
                consent.put("source_record_id", rs.getString("source_record_id"));
                consent.put("ip_address", rs.getString("ip_address"));
                consent.put("user_agent", rs.getString("user_agent"));
                consent.put("data_point_consents", new JSONParser().parse(rs.getString("data_point_consents")));
                consent.put("is_active_consent", rs.getBoolean("is_active_consent"));
                consent.put("sync_token", JWTUtil.generateSyncToken(rs.getString("user_id"), rs.getString("fiduciary_id")));
                historyArray.add(consent);
            }
        } catch (ParseException e) {
            throw new SQLException("Failed to parse data_point_consents JSON from DB: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return historyArray;
    }

    /**
     * Retrieves the most recently onboarded Data Principals for a fiduciary, shown by
     * default on the Principals screen before a DPO searches for a specific one.
     * @throws SQLException if a database access error occurs.
     */
    private JSONArray listPrincipalsFromDb(UUID fiduciaryId, int limit) throws SQLException {
        JSONArray principalsArray = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        String sql = "SELECT user_id, last_consent_mechanism, age_category, verification_status, created_at, last_ces_run, guardianship_status, guardianship_valid_until " +
                "FROM data_principal WHERE fiduciary_id = ? ORDER BY created_at DESC LIMIT ?";

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setInt(2, limit);
            rs = pstmt.executeQuery();

            while (rs.next()) {
                JSONObject principal = new JSONObject();
                principal.put("user_id", rs.getString("user_id"));
                principal.put("last_consent_mechanism", rs.getString("last_consent_mechanism"));
                principal.put("age_category", rs.getString("age_category"));
                principal.put("verification_status", rs.getString("verification_status"));
                principal.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                principal.put("last_ces_run", rs.getTimestamp("last_ces_run") != null ? rs.getTimestamp("last_ces_run").toInstant().toString() : null);
                principal.put("guardianship_status", Guardianship.effective(rs.getString("guardianship_status"),
                        rs.getObject("guardianship_valid_until", java.time.LocalDate.class), java.time.LocalDate.now()));
                principalsArray.add(principal);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return principalsArray;
    }

    /**
     * Guardian-reference audit for principals flagged MINOR: summary counts plus the most recent
     * consent records whose finding is not OK. The full list is the MINOR_GUARDIAN_AUDIT export.
     */
    @SuppressWarnings("unchecked")
    private JSONObject minorGuardianAudit(UUID fiduciaryId, boolean activeOnly, int limit) throws SQLException {
        String scope = activeOnly ? " WHERE active" : "";
        String summarySql = "SELECT COUNT(DISTINCT principal) AS minor_principals, COUNT(*) AS consents, " +
                "COUNT(*) FILTER (WHERE finding = '" + MinorConsentAudit.OK + "') AS ok, " +
                "COUNT(*) FILTER (WHERE finding = '" + MinorConsentAudit.MISSING_LOG + "') AS missing_log, " +
                "COUNT(*) FILTER (WHERE finding = '" + MinorConsentAudit.LOG_MISMATCH + "') AS log_mismatch " +
                "FROM (" + MinorConsentAudit.ROWS_SQL + ") t" + scope;
        String findingsSql = "SELECT * FROM (" + MinorConsentAudit.ROWS_SQL + ") t " +
                "WHERE finding <> '" + MinorConsentAudit.OK + "'" + (activeOnly ? " AND active" : "") +
                " ORDER BY consent_timestamp DESC LIMIT ?";

        JSONObject out = new JSONObject();
        JSONObject summary = new JSONObject();
        JSONArray findings = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(summarySql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                summary.put("minor_principals", rs.getInt("minor_principals"));
                summary.put("consents", rs.getInt("consents"));
                summary.put("ok", rs.getInt("ok"));
                summary.put("missing_log", rs.getInt("missing_log"));
                summary.put("log_mismatch", rs.getInt("log_mismatch"));
            }
            pool.cleanup(rs, pstmt, null);

            pstmt = conn.prepareStatement(findingsSql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setInt(2, limit);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("principal", rs.getString("principal"));
                row.put("consent_id", rs.getString("consent_id"));
                row.put("policy_id", rs.getString("policy_id"));
                row.put("policy_version", rs.getString("policy_version"));
                row.put("consent_timestamp", rs.getTimestamp("consent_timestamp").toInstant().toString());
                row.put("active", rs.getBoolean("active"));
                row.put("guardian_id", rs.getString("guardian_id"));
                row.put("verification_log_id", rs.getString("verification_log_id"));
                row.put("finding", rs.getString("finding"));
                findings.add(row);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        out.put("summary", summary);
        out.put("findings", findings);
        out.put("limit", limit);
        return out;
    }

    /**
     * Links anonymous user consent records to an authenticated Data Principal ID.
     * This operation is transactional.
     * @throws SQLException if a database access error occurs.
     */
    /** @return why the two IDs may not be linked, or null once they are */
    private String linkUserConsentRecords(String anonymousUserId, String authenticatedUserId, UUID fiduciaryId, UUID appId) throws SQLException {
        List<AppPurposes.Link> appLinks = AppPurposes.links(appId); // read before the transaction takes its connection
        Connection conn = null;
        PreparedStatement pstmtUpdateConsent = null;
        PreparedStatement pstmtDeactivate = null;
        PoolDB pool = new PoolDB();
        String deactivateSql = "UPDATE consent_records SET is_active_consent = FALSE, last_updated_at = NOW() WHERE user_id = ? AND fiduciary_id = ? AND is_active_consent = TRUE";

        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false); // Start transaction
            for (String id : new java.util.TreeSet<>(java.util.List.of(anonymousUserId, authenticatedUserId))) PrincipalLock.acquire(conn, fiduciaryId, id);

            // Consent given under another policy cannot replace the account's: linking would switch the account's off.
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT user_id, policy_id FROM consent_records WHERE fiduciary_id = ? AND user_id IN (?, ?) AND is_active_consent = TRUE FOR UPDATE")) {
                ps.setObject(1, fiduciaryId);
                ps.setString(2, anonymousUserId);
                ps.setString(3, authenticatedUserId);
                String anonymousPolicy = null, accountPolicy = null;
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        if (anonymousUserId.equals(rs.getString(1))) anonymousPolicy = rs.getString(2);
                        else accountPolicy = rs.getString(2);
                    }
                }
                if (anonymousPolicy != null && accountPolicy != null && !anonymousPolicy.equals(accountPolicy)) {
                    conn.rollback();
                    return "'link_user' cannot link consent given under policy '" + anonymousPolicy + "' to an account whose consent is under policy '" + accountPolicy + "'.";
                }
                if (anonymousPolicy != null && !appLinks.isEmpty() && AppPurposes.forPolicy(appLinks, anonymousPolicy) == null) {
                    conn.rollback();
                    return "'link_user' cannot link consent given under policy '" + anonymousPolicy + "': this App is not linked to it.";
                }
            }

            // Deactivate previous active consent for this authenticated user and fiduciary (if any)
            pstmtDeactivate = conn.prepareStatement(deactivateSql);
            pstmtDeactivate.setString(1, authenticatedUserId);
            pstmtDeactivate.setObject(2, fiduciaryId);
            pstmtDeactivate.executeUpdate();

            // Update Consent Record
            // Scoped to this fiduciary: without it, naming another tenant's principal as the "anonymous" id
            // would re-assign that person's consent records in every fiduciary.
            String updateConsentSql = "UPDATE consent_records SET user_id = ?, last_updated_at = NOW() WHERE user_id = ? AND fiduciary_id = ?";
            org.tsicoop.dpdpcms.util.ConsentChange.allow(conn);
            pstmtUpdateConsent = conn.prepareStatement(updateConsentSql);
            pstmtUpdateConsent.setString(1, authenticatedUserId);
            pstmtUpdateConsent.setString(2, anonymousUserId);
            pstmtUpdateConsent.setObject(3, fiduciaryId);
            pstmtUpdateConsent.executeUpdate();

            // 3. Make sure a data_principal row exists. Existing values (age_category, guardian, verification)
            // are never touched: only a guardian verification sets those.
            try (PreparedStatement pstmt = conn.prepareStatement(
                    "INSERT INTO data_principal (user_id, fiduciary_id) VALUES (?, ?) ON CONFLICT (user_id, fiduciary_id) DO NOTHING")) {
                pstmt.setString(1, authenticatedUserId);
                pstmt.setObject(2, fiduciaryId);
                pstmt.executeUpdate();
            }

            conn.commit(); // Commit transaction
        } catch (SQLException e) {
            if (conn != null) {
                try {
                    conn.rollback();
                } catch (SQLException ex) {
                    ex.printStackTrace();
                }
            }
            throw e;
        } finally {
            pool.cleanup(null, pstmtUpdateConsent, conn);
        }

        // Audit Log: Log the link user event
        JSONObject auditContext = new JSONObject();
        auditContext.put("action", Constants.ACTION_LINK_USER);
        auditContext.put("anonymous_id", anonymousUserId);
        auditContext.put("principal", authenticatedUserId);
        new Audit().logEventAsync(authenticatedUserId, fiduciaryId, Constants.SERVICE_TYPE_APP, appId , Constants.ACTION_LINK_USER, auditContext.toJSONString());
        return null;
    }

    // --- Processor authorization helpers ---

    private String getAppNameForAuth(UUID appId) {
        if (appId == null) return null;
        String sql = "SELECT name FROM apps WHERE id = ?";
        PoolDB pool = null;
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, appId);
            rs = pstmt.executeQuery();
            return rs.next() ? rs.getString("name") : null;
        } catch (Exception e) {
            return null; // fail-open
        } finally {
            if (pool != null) try { pool.cleanup(rs, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    private JSONObject getPolicyContentByVersion(String policyId, String version, UUID fiduciaryId) {
        if (policyId == null || version == null) return null;
        String sql = "SELECT policy_content FROM consent_policies WHERE id = ? AND version = ? AND fiduciary_id = ?";
        PoolDB pool = null;
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, policyId);
            pstmt.setString(2, version);
            pstmt.setObject(3, fiduciaryId);
            rs = pstmt.executeQuery();
            if (!rs.next()) return null;
            return (JSONObject) new JSONParser().parse(rs.getString("policy_content"));
        } catch (Exception e) {
            return null; // fail-open
        } finally {
            if (pool != null) try { pool.cleanup(rs, pstmt, conn); } catch (Exception ignored) {}
        }
    }

    @SuppressWarnings("unchecked")
    private boolean isProcessorAuthorized(String appName, String purposeId, JSONObject policyContent) {
        try {
            String lang = (String) policyContent.keySet().iterator().next();
            JSONObject block = (JSONObject) policyContent.get(lang);
            if (block == null) return true;
            JSONArray purposes = (JSONArray) block.get("data_processing_purposes");
            if (purposes == null) return true;
            for (Object o : purposes) {
                JSONObject p = (JSONObject) o;
                if (!purposeId.equals(p.get("id"))) continue;
                Object rtp = p.get("recipients_or_third_parties");
                if (!(rtp instanceof JSONArray) || ((JSONArray) rtp).isEmpty()) return true;
                for (Object r : (JSONArray) rtp) {
                    if (r != null && appName.equalsIgnoreCase(r.toString())) return true;
                }
                return false; // rtp is non-empty and appName not found
            }
        } catch (Exception ignored) {}
        return true; // purpose not found or parse error - fail-open
    }
}

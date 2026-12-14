package org.tsicoop.dpdpcms.framework;

import org.tsicoop.dpdpcms.util.ViewLog;
import org.tsicoop.dpdpcms.util.AppVersion;
import org.tsicoop.dpdpcms.util.Env;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONObject; // For parsing input in validateRequestFunc
import org.tsicoop.dpdpcms.service.v1.Job;
import org.tsicoop.dpdpcms.service.v1.Wallet;
import org.tsicoop.dpdpcms.service.v1.WidgetPublic;

import java.io.IOException;
import java.util.*;


public class InterceptingFilter implements Filter {

    private static final String URL_DELIMITER = "/";
    private static final String ADMIN_URI_PATH = "admin";
    private static final String CLIENT_URI_PATH = "client";
    private static final String BOOTSTRAP_URI_PATH = "bootstrap";
    private static final String PUBLIC_URI_PATH = "public";

    private static final Set<String> PUBLIC_ALLOWED_FUNCS = new HashSet<>(Arrays.asList(
            "principal_login",
            "list_active_fiduciaries",
            "list_fiduciary_personas",
            "request_principal_otp"
    ));
    private static final String API_PREFIX = "/api/v1/"; // Assuming API paths are /api/v1/user, /api/v1/policy etc.
    /** The hosted widget's public path, {@code /api/v1/widget/{app_id}}. The console's widget service is /api/v1/admin/widget. */
    private static final String WIDGET_PREFIX = API_PREFIX + "widget/";

    // Whitelist of _func values allowed for client API calls
    private static final Set<String> CLIENT_ALLOWED_FUNCS = new HashSet<>(Arrays.asList(
            "record_consent",
            "get_active_consent", // Renamed from getPrincipal to match ConsentRecordService
            "get_policy", // For specific policy version retrieval
            "get_active_policy", // For active policy retrieval
            "link_user",
            "submit_grievance", // Allowing grievance submission from client
            "submit_grievance_feedback",
            "submit_rights_request",
            "get_withdrawal_implications",
            "create_nomination",
            "list_nominations",
            "revoke_nomination",
            "list_closed_purposes",
            "get_rights_request",
            "list_user_rights_requests",
            "upload_grievance_attachment",
            "get_grievance_attachment",
            "get_grievance",
            "validate_consent",
            "list_consent_history",
            "list_user_grievances",
            "get_consent_record_details",
            "withdraw_consent",
            "erasure_request",
            "list_purge_requests",
            "update_purge_status",
            "list_notifications",
            "mark_notification_read",
            "record_parent_consent",
            "record_guardian_consent",
            "mark_adult",
            "list_active_policies"
    ));

    private static final Set<String> ADMIN_NOAUTH_FUNCS = new HashSet<>(Arrays.asList(
            "reset_password",
            "login",
            // MFA steps authenticate themselves (challenge token, enrol-only token or session token)
            "enrol_mfa",
            "verify_mfa",
            "verify_recovery_key",
            "reset_password_via_recovery"
    ));

    // Permission Scopes
    private static final String SCOPE_READ = "READ";
    private static final String SCOPE_WRITE = "WRITE";
    private static final String SCOPE_PURGE = "PURGE";

    // Mapping of functions to Permission Scopes as per rbac_mapping.md
    private static final Map<String, String> CLIENT_FUNC_SCOPES = new HashMap<>();

    static {
        // --- WRITE SCOPE ---
        CLIENT_FUNC_SCOPES.put("record_consent", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("record_parent_consent", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("record_guardian_consent", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("mark_adult", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("link_user", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("withdraw_consent", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("submit_grievance", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("submit_grievance_feedback", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("submit_rights_request", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("create_nomination", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("revoke_nomination", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("upload_grievance_attachment", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("mark_notification_read", SCOPE_WRITE);
        CLIENT_FUNC_SCOPES.put("erasure_request", SCOPE_WRITE);

        // --- READ SCOPE ---
        CLIENT_FUNC_SCOPES.put("get_active_consent", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_consent_history", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_consent_record_details", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("validate_consent", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_grievance", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_grievance_attachment", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_rights_request", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_withdrawal_implications", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_nominations", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_closed_purposes", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_user_rights_requests", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_user_grievances", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_policy", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("get_active_policy", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_notifications", SCOPE_READ);
        CLIENT_FUNC_SCOPES.put("list_active_policies", SCOPE_READ);

        // --- PURGE SCOPE ---
        CLIENT_FUNC_SCOPES.put("list_purge_requests", SCOPE_PURGE);
        CLIENT_FUNC_SCOPES.put("update_purge_status", SCOPE_PURGE);
    }
    
    @Override
    public void destroy() {
        // Any cleanup of resources
    }

    static {
        // Static initialization if needed
    }

    /**
     * Returns true when the request Origin is acceptable.
     * Enforcement only activates when ALLOWED_ORIGINS env var is set and the Origin header is present.
     */
    private boolean isOriginAllowed(HttpServletRequest req) {
        String origin = req.getHeader("Origin");
        if (origin == null) return true;
        String allowedOrigins = System.getenv("ALLOWED_ORIGINS");
        if (allowedOrigins == null || allowedOrigins.trim().isEmpty()) return false;
        for (String allowed : allowedOrigins.split(",")) {
            if (allowed.trim().equalsIgnoreCase(origin)) return true;
        }
        return false;
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        // Who the caller is has to be looked up across organisations. The scope is narrowed once that is known (db/47).
        try (OrgScope.Scope signIn = OrgScope.all()) {
            route(request, response, chain);
        }
    }

    private void route(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;
        String method = req.getMethod();
        String uri = req.getRequestURI();
        String servletPath = req.getServletPath(); // e.g., /api/v1/user, /api/v1/policy

        // The widget path is called by browsers on other websites, with no key. It sets its own headers (CORS follows the
        // App's web addresses, not ALLOWED_ORIGINS) and does its own checks, so it must be taken before everything else.
        if (uri.startsWith(WIDGET_PREFIX)) {
            WidgetPublic.serve(req, res, uri.substring(WIDGET_PREFIX.length()));
            return;
        }

        // CORS - origin driven by environment; defaults to deny-all if unset
        String allowedOrigin = System.getenv("ALLOWED_ORIGINS");
        if (allowedOrigin != null && !allowedOrigin.trim().isEmpty()) {
            res.setHeader("Access-Control-Allow-Origin", allowedOrigin.trim());
        }
        res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        res.setHeader("Access-Control-Allow-Headers", "Origin, Content-Type, Accept, Authorization, X-API-KEY");
        res.setHeader("Access-Control-Max-Age", "3600");

        // Security headers
        res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self'; style-src 'self'");
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");

        res.setCharacterEncoding("UTF-8");
        res.setContentType("application/json");

        // Security Context Routing
        // The Wallet Sync endpoint uses scoped tokens instead of master API keys.
        // We bypass the standard key validation for this specific path.
        // To do: Dont directly reference Wallet class here
        if (uri.contains("/client/wallet/sync")) {
            // Forward to Wallet Service logic
            // The Wallet service handles its own 'validateSyncToken' logic internally
            InputProcessor.processInput(req, res);
            new Wallet().post(req, res);
            return;
        }

        if ("GET".equalsIgnoreCase(method) && uri.contains("/admin/job")) {
            InputProcessor.processInput(req, res);
            if (!InputProcessor.processAdminHeader(req, res)) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized", "Authentication failed.", uri);
                return;
            }
            if (!AccessControl.check(req, res, "job", "download_file")) return;
            try (OrgScope.Scope org = operatorScope(req)) {
                new Job().post(req, res);
                ViewLog.record(req, res, "job", "download_file");
            }
            return;
        }

        // Handle OPTIONS preflight requests for CORS
        if ("OPTIONS".equalsIgnoreCase(method)) {
            res.setStatus(HttpServletResponse.SC_OK);
            return;
        }

        Properties apiRegistry = SystemConfig.getProcessorConfig(); // Assuming this loads servlet mappings
        // Properties config = SystemConfig.getAppConfig(); // Unused in original, keeping for template consistency

        // Check if the request URI starts with our API prefix
        if (!uri.startsWith(API_PREFIX)) {
            chain.doFilter(request, response); // Not an API call we manage, pass through
            return;
        }

        // Determine if it's an Admin or Client API call based on path
        String pathAfterApiPrefix = uri.substring(API_PREFIX.length()); // e.g., "user", "policy", "admin/user", "client/consent"
        String[] pathSegments = pathAfterApiPrefix.split(URL_DELIMITER);

        String apiCategory = null; // "admin" or "client"
        String serviceName = null; // "user", "policy", "consent" etc.

        if (pathSegments.length >= 1) {
            if (CLIENT_URI_PATH.equalsIgnoreCase(pathSegments[0])) {
                apiCategory = CLIENT_URI_PATH;
                if (pathSegments.length >= 2) {
                    serviceName = pathSegments[1]; // e.g., /api/v1/client/consent -> serviceName "consent"
                }
            } else if (ADMIN_URI_PATH.equalsIgnoreCase(pathSegments[0])){
                // If it's directly /api/v1/user or /api/v1/policy, assume it's an admin endpoint by default
                // Or, you could make it explicitly invalid if not prefixed with /admin or /client
                apiCategory = ADMIN_URI_PATH; // Default to admin if no explicit category
                if (pathSegments.length >= 2) {
                    serviceName = pathSegments[1]; // e.g., /api/v1/admin/policy -> serviceName "policy"
                }
            } else if (BOOTSTRAP_URI_PATH.equalsIgnoreCase(pathSegments[0])){
                apiCategory = BOOTSTRAP_URI_PATH;
                if (pathSegments.length >= 2) {
                    serviceName = pathSegments[1];
                }
            } else if (PUBLIC_URI_PATH.equalsIgnoreCase(pathSegments[0])){
                apiCategory = PUBLIC_URI_PATH;
                if (pathSegments.length >= 2) {
                    serviceName = pathSegments[1];
                }
            }else{
                apiCategory = ADMIN_URI_PATH; // Default to admin if no explicit category
                serviceName = pathSegments[0];
            }
        }

        // Construct the full servlet path for lookup in apiRegistry
        // This assumes apiRegistry stores paths like "/api/v1/user" not "/api/v1/admin/user"
        // If your apiRegistry stores "/api/v1/admin/user", then use servletPath directly.
        String targetServletPath = API_PREFIX + (serviceName != null ? serviceName : "");
        if (!apiRegistry.containsKey(targetServletPath.trim())) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "API endpoint not found: " + uri, uri);
            return;
        }

        String classname = apiRegistry.getProperty(targetServletPath.trim());
        if (classname == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Configuration Error", "Servlet class not mapped for: " + uri, uri);
            return;
        }

        boolean authenticated = false;
        String errorMessage = "Authentication failed.";

        // --- Validate _func and specific permissions for POST requests ---
        if (!"POST".equalsIgnoreCase(method)) {
            res.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed");
            return;
        }

        // Origin validation: for admin browser requests, reject if Origin is present but not in allowlist.
        // Client API calls are server-to-server and typically have no Origin header - not checked.
        if (ADMIN_URI_PATH.equalsIgnoreCase(apiCategory) && !isOriginAllowed(req)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Origin not permitted.", uri);
            return;
        }

        // --- Authentication & Authorization ---
        try {
            InputProcessor.processInput(req, res);
            JSONObject inputJson = InputProcessor.getInput(req); // null when the body is not one valid JSON object
            if (inputJson == null) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                        "The request body is not valid JSON. Send one JSON object, with each key once.", uri);
                return;
            }
            Object funcValue = inputJson.get("_func");
            String func = funcValue instanceof String ? (String) funcValue : null;
            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", uri);
                return;
            }
            // NOTE: schema validation (InputProcessor.validate) must run only AFTER authentication.
            // Its 400 responses name missing required fields, which would otherwise let
            // unauthenticated callers enumerate the API parameter schema.

            // Enforce _func whitelist for Client APIs
            if (CLIENT_URI_PATH.equalsIgnoreCase(apiCategory)) {
                if (!CLIENT_ALLOWED_FUNCS.contains(func.toLowerCase())) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Function '" + func + "' is not allowed for client API access.", uri);
                    return;
                }

                String requiredScope = CLIENT_FUNC_SCOPES.get(func.toLowerCase());

                // Try PRINCIPAL Bearer JWT first (data principal self-service portal)
                String authHeader = req.getHeader("Authorization");
                if (authHeader != null && authHeader.startsWith("Bearer ")) {
                    io.jsonwebtoken.Claims pc = JWTUtil.getPrincipalClaims(authHeader.substring(7));
                    if (pc != null) {
                        if (SCOPE_PURGE.equals(requiredScope)) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "PURGE operations are not permitted via Principal tokens.", uri);
                            return;
                        }
                        req.setAttribute("fiduciary_id", pc.get("fid"));
                        req.setAttribute("principal_user_id", pc.getSubject());
                        req.setAttribute("auth_via_principal_jwt", Boolean.TRUE);
                        authenticated = true;
                    }
                }
                // Fall back to API Key/Secret if no valid principal token
                if (!authenticated) {
                    if (!InputProcessor.processClientHeader(req, res)) {
                        // processClientHeader already sent its own 401 response
                        // (missing or invalid key/secret) -- don't fall through to
                        // the generic 401 below, or the client gets two concatenated
                        // JSON error bodies in one response.
                        return;
                    }
                    if (InputProcessor.hasPermission(req, requiredScope)) {
                        authenticated = true;
                    }
                }
            } else if (ADMIN_URI_PATH.equalsIgnoreCase(apiCategory)) {
                if (ADMIN_NOAUTH_FUNCS.contains(func.toLowerCase())) {
                    authenticated = true;
                } else {
                    authenticated = InputProcessor.processAdminHeader(req, res);
                }
            } else if (BOOTSTRAP_URI_PATH.equalsIgnoreCase(apiCategory)){
                // Only the first-run setup service is allowed unauthenticated here -
                // it self-gates via AdminSetup.isAdminUserExists(). Every other service
                // must go through normal admin auth, not this bootstrap prefix.
                authenticated = "setup".equalsIgnoreCase(serviceName);
            } else if (PUBLIC_URI_PATH.equalsIgnoreCase(apiCategory)) {
                if (!PUBLIC_ALLOWED_FUNCS.contains(func.toLowerCase())) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Function '" + func + "' is not allowed on the public API.", uri);
                    return;
                }
                authenticated = true;
            } else {
                // If no category specified, or unknown category, deny by default
                errorMessage = "API category not specified or recognized. Access denied.";
            }

            if (!authenticated) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized", errorMessage, uri);
                return;
            }

            // Client API: the credential's fiduciary overrides whatever the body names
            if (CLIENT_URI_PATH.equalsIgnoreCase(apiCategory)) {
                if (!AccessControl.checkClient(req, res, func)) {
                    return; // 403 already sent
                }
                // An App's key works only once the DPO has activated the App. Principals' own tokens are not Apps.
                if (!Boolean.TRUE.equals(req.getAttribute("auth_via_principal_jwt"))) {
                    String refused = org.tsicoop.dpdpcms.util.AppActivation.refusal(
                            org.tsicoop.dpdpcms.util.AppActivation.stateForKey(req.getHeader("X-API-Key")), func);
                    if (refused != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", refused, uri);
                        return;
                    }
                }
            }

            // Operator API: role permissions and tenant binding
            if (ADMIN_URI_PATH.equalsIgnoreCase(apiCategory) && !ADMIN_NOAUTH_FUNCS.contains(func.toLowerCase())) {
                if (!AccessControl.check(req, res, serviceName, func)) {
                    return; // 403 already sent
                }
            }

            // Authenticated (or explicitly unauthenticated-by-design): now validate the payload
            if (!InputProcessor.validate(req, res)) { // Validates content-type and basic body parsing
                return; // Error response already sent by InputProcessor
            }

            // --- Instantiate and execute Servlet ---
            Action action = ((Action) Class.forName(classname).getConstructor().newInstance());

            // Sign-in, setup and the public pages work across organisations; everyone signed in, in their own only.
            try (OrgScope.Scope org = CLIENT_URI_PATH.equalsIgnoreCase(apiCategory) ? OrgScope.of(InputProcessor.getCallerFiduciaryId(req))
                    : ADMIN_URI_PATH.equalsIgnoreCase(apiCategory) && !ADMIN_NOAUTH_FUNCS.contains(func.toLowerCase()) ? operatorScope(req)
                    : OrgScope.all()) {
                // The service's own validate method (e.g., checking method, specific input fields)
                boolean validRequest = action.validate(method, req, res);
                if (validRequest) {
                    action.post(req, res);
                    ViewLog.record(req, res, serviceName, func);
                }
            }
        } catch (Exception e) { // Catch any other unexpected exceptions
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", "An unexpected error occurred: " + e.getMessage(), uri);
        }
    }

    /** A platform ADMIN works across organisations; every other operator in their own. */
    private static OrgScope.Scope operatorScope(HttpServletRequest req) {
        return InputProcessor.isAdminCaller(req) ? OrgScope.all() : OrgScope.of(InputProcessor.getVerifiedFiduciaryId(req));
    }

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        org.tsicoop.dpdpcms.util.SecretGuard.enforce(); // refuses weak/dev secrets unless TSI_DPDP_CMS_ENV=local
        SystemConfig.loadProcessorConfig(filterConfig.getServletContext()); // Assuming this method name
        System.out.println("Loaded TSI Processor Config");
        SystemConfig.loadAppConfig(filterConfig.getServletContext());
        System.out.println("Loaded TSI App Config");
        JSONSchemaValidator.createInstance(filterConfig.getServletContext());
        System.out.println("Loaded TSI Schema Validator");
        System.out.println(AppVersion.display() + " Service started in " + System.getenv("TSI_DPDP_CMS_ENV") + " environment");
        System.out.println("Access control: ENFORCED (role permissions and tenant binding).");
        System.out.println("MFA: enrolment available to all operators; " + (org.tsicoop.dpdpcms.util.MfaPolicy.enforcing()
                ? "ENFORCED for ADMIN and DPO." : "not enforced (set MFA_ENFORCE=true or TSI_DPDP_CMS_ENV=production)."));
        if (!Env.isSet()) {
            System.err.println("[WARNING] " + Env.VAR + " is not set. Running as NON-PRODUCTION: DUMMY_OTP principal login is allowed and evidence certificates are signed with a transient key and are unverifiable. Set " + Env.VAR + "=production for a production deployment (or =local for development).");
        } else if (!Env.isRecognized()) {
            System.err.println("[WARNING] " + Env.VAR + "='" + Env.raw() + "' is not a recognised value (production, local, development). Treating it as NON-PRODUCTION: DUMMY_OTP login is allowed and certificates are signed with a transient key. If this is a production deployment, set " + Env.VAR + "=production.");
        }
    }
}
package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.util.*;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.*;
import java.time.Instant;
import java.util.*;

/**
 * The browser's side of the hosted widget: POST /api/v1/widget/{app_id}, with no API key. A request is answered only
 * for an active website App with an activated widget, from one of the App's web addresses, and only for the four
 * functions below. The caller never names a principal: an anonymous visitor is named by the server and afterwards
 * identified by the visitor token it was given; a signed-in user is named by the user token the website's backend
 * obtained for them.
 */
public final class WidgetPublic {
    private WidgetPublic() {}

    static final int MAX_BODY_BYTES = 32 * 1024;
    private static final String TOKEN_HEADER = "X-Widget-Token";
    private static final long MINUTE = 60_000L, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
    private static final int PER_APP_PER_MINUTE = limit("WIDGET_APP_PER_MINUTE", 1200);
    private static final int PER_ADDRESS_PER_MINUTE = limit("WIDGET_ADDRESS_PER_MINUTE", 60);
    private static final int NEW_VISITORS_PER_ADDRESS_PER_HOUR = limit("WIDGET_ADDRESS_NEW_VISITORS_PER_HOUR", 20);
    private static final int NEW_VISITORS_PER_APP_PER_DAY = limit("WIDGET_DAILY_NEW_VISITORS", 10000);
    private static final SecureRandom RANDOM = new SecureRandom();

    private static int limit(String name, int otherwise) {
        try {
            int v = Integer.parseInt(String.valueOf(System.getenv(name)).trim());
            return v > 0 ? v : otherwise;
        } catch (NumberFormatException e) {
            return otherwise;
        }
    }

    /** A refusal: the status, and a code the widget can act on. */
    private static final class Refusal extends Exception {
        final int status; final String code;
        Refusal(int status, String code, String message) { super(message); this.status = status; this.code = code; }
    }

    private static final class Context {
        HttpServletRequest req; WidgetStore.Widget widget; String origin;
        AppPurposes.Link link; WidgetStore.Notice notice;   // of the audience asking; null if not served just now
        AppPurposes.Link visitorLink;
        String user;                                        // the signed-in user named by a user token, else null
        Set<String> closed;
    }

    /** @param path what follows /api/v1/widget/ : the App ID */
    public static void serve(HttpServletRequest req, HttpServletResponse res, String path) {
        res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        res.setHeader("Content-Security-Policy", "default-src 'none'");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("Vary", "Origin");
        try {
            Context c = new Context();
            c.req = req;
            c.widget = widgetFor(path);
            String origin = req.getHeader("Origin");
            c.origin = origin == null ? null : OriginRules.normalize(origin, Env.isProduction());
            // One answer for every reason, so that App IDs cannot be probed. Without CORS headers the page cannot read it.
            if (c.widget == null || !c.widget.live() || c.origin == null || !c.widget.origins.contains(c.origin))
                throw new Refusal(403, "not_available", "This widget is not available for this web address.");
            res.setHeader("Access-Control-Allow-Origin", origin);

            if ("OPTIONS".equalsIgnoreCase(req.getMethod())) {
                res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
                res.setHeader("Access-Control-Allow-Headers", "Content-Type, " + TOKEN_HEADER);
                res.setHeader("Access-Control-Max-Age", "600");
                res.setStatus(HttpServletResponse.SC_NO_CONTENT);
                return;
            }
            if (!"POST".equalsIgnoreCase(req.getMethod())) throw new Refusal(405, "method", "Only POST is supported.");
            String type = req.getContentType();
            if (type == null || !type.toLowerCase().startsWith("application/json")) throw new Refusal(415, "content_type", "Send application/json.");
            // The App's limit comes first, so that it bounds how many per-address counters can be created.
            String app = c.widget.appId.toString();
            if (!LoginRateLimiter.isAllowed("widget-app:" + app, PER_APP_PER_MINUTE, MINUTE)
                    || !LoginRateLimiter.isAllowed("widget:" + app + ":" + LoginRateLimiter.getClientIp(req), PER_ADDRESS_PER_MINUTE, MINUTE))
                throw new Refusal(429, "rate_limited", "Too many requests. Try again shortly.");

            JSONObject input = body(req);
            if (!WidgetRules.isFunction(input.get("_func"))) throw new Refusal(403, "function", "That function is not available to the widget.");
            String problem = WidgetRules.requestProblem(input);
            if (problem != null) throw new Refusal(400, "invalid_request", problem);

            c.closed = new Consent().getClosedPurposes(c.widget.fiduciaryId);
            String token = req.getHeader(TOKEN_HEADER);
            c.user = token == null || token.isEmpty() ? null : JWTUtil.getWidgetUserSubject(token, c.widget.appId);
            String audience = c.user == null ? AppPurposes.VISITOR : AppPurposes.SIGNED_IN;
            c.visitorLink = c.widget.serves(AppPurposes.VISITOR) ? link(c.widget.appId, AppPurposes.VISITOR) : null;
            if (c.widget.serves(audience)) c.link = c.user == null ? c.visitorLink : link(c.widget.appId, audience);
            if (c.user != null && c.link == null) throw INVALID_TOKEN;   // signed-in users are not served any more
            if (c.link != null) c.notice = WidgetStore.notice(c.widget.fiduciaryId, c.link.policyId);
            switch ((String) input.get("_func")) {
                case WidgetRules.GET_CONFIG: OutputProcessor.send(res, 200, config(c)); break;
                case WidgetRules.GET_CONSENT: OutputProcessor.send(res, 200, consent(c)); break;
                case WidgetRules.TRANSFER: OutputProcessor.send(res, 200, transfer(c, input)); break;
                default: record(c, res, input);
            }
        } catch (SignInTransfer.Refused r) {
            OutputProcessor.errorResponse(res, r.status, r.code, r.getMessage(), req.getRequestURI());
        } catch (Refusal r) {
            OutputProcessor.errorResponse(res, r.status, r.code, r.getMessage(), req.getRequestURI());
        } catch (ReusedId.Refused e) {
            OutputProcessor.errorResponse(res, 409, "conflict", "This choice cannot be recorded.", req.getRequestURI());
        } catch (Exception e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, 500, "error", "The request could not be processed.", req.getRequestURI());
        }
    }

    private static WidgetStore.Widget widgetFor(String path) throws SQLException {
        if (path == null || !path.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")) return null;
        return WidgetStore.load(UUID.fromString(path));
    }

    private static AppPurposes.Link link(UUID appId, String audience) throws SQLException {
        for (AppPurposes.Link l : AppPurposes.links(appId)) if (l.audience.equals(audience)) return l;
        return null;
    }

    private static JSONObject body(HttpServletRequest req) throws Refusal, IOException {
        Refusal tooLarge = new Refusal(413, "too_large", "The request is larger than 32 KB.");
        if (req.getContentLengthLong() > MAX_BODY_BYTES) throw tooLarge;
        req.setCharacterEncoding("UTF-8");
        BufferedReader reader = req.getReader();
        StringBuilder text = new StringBuilder();
        char[] buffer = new char[4096];
        for (int n; (n = reader.read(buffer)) >= 0; ) {
            text.append(buffer, 0, n);
            if (text.length() > MAX_BODY_BYTES) throw tooLarge;
        }
        if (text.toString().getBytes(StandardCharsets.UTF_8).length > MAX_BODY_BYTES) throw tooLarge;
        Refusal bad = new Refusal(400, "invalid_request", "Send a JSON object.");
        if (!text.toString().trim().startsWith("{")) throw bad;
        try { return JacksonUtil.parse(text.toString()); }
        catch (Exception e) { throw bad; }
    }

    // --- the visitor ------------------------------------------------------------------------

    private static final class Held {
        JSONArray entries = new JSONArray(); String version, policyId; Instant recordedAt;
    }

    private static final Refusal INVALID_TOKEN = new Refusal(401, "invalid_token", "This token is no longer valid.");

    /** The visitor named by the request's token, or null if it carries none. */
    private static String visitor(Context c) throws Refusal, SQLException {
        String token = c.req.getHeader(TOKEN_HEADER);
        if (token == null || token.isEmpty()) return null;
        String userId = JWTUtil.getVisitorSubject(token, c.widget.appId);
        if (userId == null) throw INVALID_TOKEN;
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            if (!visitorOpen(conn, c.widget.fiduciaryId, userId)) throw INVALID_TOKEN;
        } finally {
            pool.cleanup(null, null, conn);
        }
        return userId;
    }

    /** Whom the request is for: the signed-in user, else the visitor, else nobody yet. */
    private static String subject(Context c) throws Refusal, SQLException {
        return c.user != null ? c.user : visitor(c);
    }

    private static boolean visitorOpen(Connection conn, UUID fid, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT 1 FROM data_principal WHERE fiduciary_id = ? AND user_id = ? AND principal_type = 'ANONYMOUS' AND visitor_closed_at IS NULL")) {
            p.setObject(1, fid);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) { return r.next(); }
        }
    }

    private static boolean isMinor(Connection conn, UUID fid, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT 1 FROM data_principal WHERE fiduciary_id = ? AND user_id = ? AND age_category = 'MINOR'")) {
            p.setObject(1, fid);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) { return r.next(); }
        }
    }

    /** The latest record; empty if there is none. A user's is the latest under the signed-in policy. */
    private static Held held(Connection conn, Context c, String userId) throws SQLException {
        Held held = new Held();
        try (PreparedStatement p = conn.prepareStatement("SELECT policy_id, policy_version, data_point_consents::text, created_at FROM consent_records " +
                "WHERE fiduciary_id = ? AND user_id = ?" + (c.user == null ? "" : " AND policy_id = ?") + " ORDER BY created_at DESC LIMIT 1")) {
            p.setObject(1, c.widget.fiduciaryId);
            p.setString(2, userId);
            if (c.user != null) p.setString(3, c.link.policyId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return held;
                held.policyId = r.getString(1);
                held.version = r.getString(2);
                try { held.entries = (JSONArray) new JSONParser().parse(r.getString(3)); }
                catch (Exception e) { throw new SQLException("Unreadable data_point_consents", e); }
                held.recordedAt = r.getTimestamp(4).toInstant();
            }
        }
        return held;
    }

    private static Held held(Context c, String userId) throws SQLException, Refusal {
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            Held held = held(conn, c, userId);
            // The App has been linked to another policy since: the browser starts again as a new visitor.
            if (elsewhere(c, held)) throw INVALID_TOKEN;
            try (PreparedStatement p = conn.prepareStatement("UPDATE data_principal SET last_seen_at = NOW() WHERE fiduciary_id = ? AND user_id = ?")) {
                p.setObject(1, c.widget.fiduciaryId);
                p.setString(2, userId);
                p.executeUpdate();
            }
            return held;
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    private static boolean elsewhere(Context c, Held held) {
        return c.link != null && held.policyId != null && !c.link.policyId.equals(held.policyId);
    }

    /** What the choices are now, for the linked purposes: a closed or lapsed "yes" no longer counts. */
    @SuppressWarnings("unchecked")
    private static JSONArray choices(Context c, JSONArray entries) {
        JSONArray out = new JSONArray();
        if (c.link == null) return out;
        for (Object o : entries) {
            JSONObject e = (JSONObject) o;
            Object id = e.get("data_point_id");
            if (!c.link.purposes.contains(id)) continue;
            boolean granted = Boolean.TRUE.equals(e.get("consent_granted")) && !c.closed.contains(id);
            Object expiry = e.get("consent_expiry");
            if (granted && expiry != null && ExpiryDates.isExpired(expiry.toString(), Instant.now())) granted = false;
            JSONObject one = new JSONObject();
            one.put("purpose_id", id);
            one.put("granted", granted);
            if (Boolean.TRUE.equals(e.get(ConsentMerge.SWITCHED_OFF))) one.put(ConsentMerge.SWITCHED_OFF, true);
            out.add(one);
        }
        return out;
    }

    /** Adds the choices and what needs an answer. */
    @SuppressWarnings("unchecked")
    private static void describe(Context c, JSONObject out, Held held) throws SQLException {
        out.put("choices", choices(c, held.entries));
        out.put("recorded_policy_version", held.version);
        if (c.link == null || held.version == null) return;
        JSONObject reconsent = ReconsentStore.forRecord(c.widget.fiduciaryId, c.link.policyId, held.entries, held.version, c.link.purposes, c.closed);
        if (reconsent == null) return;
        out.put("needs_answer", reconsent.get("needs_answer"));
        if (reconsent.get("ask_again_reason") != null) out.put("ask_again_reason", reconsent.get("ask_again_reason"));
    }

    // --- get_config and get_consent ---------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static JSONObject config(Context c) throws Refusal, SQLException {
        JSONObject out = new JSONObject();
        out.put("audiences", c.widget.audiences);
        out.put("branding", c.widget.branding);
        out.put("powered_by", BrandConfig.name());
        out.put("cleanup", c.widget.cleanup);
        if (c.notice != null) {
            JSONObject policy = new JSONObject();
            policy.put("policy_id", c.notice.policyId);
            policy.put("version", c.notice.version);
            policy.put("content", WidgetRules.withLabels(AppPurposes.filter(c.notice.content, c.link.purposes), c.widget.labels, true));
            JSONArray closed = new JSONArray();
            for (String id : c.link.purposes) if (c.closed.contains(id)) closed.add(id);
            policy.put("closed_purposes", closed);
            if (c.user != null && c.visitorLink != null) {
                // So that a script the website tagged with a visitor purpose follows the user's paired purpose.
                JSONObject pairs = new JSONObject();
                c.link.pairs.forEach((mine, theirs) -> {
                    if (c.link.purposes.contains(mine) && c.visitorLink.purposes.contains(theirs)) pairs.put(theirs, mine);
                });
                policy.put("pairs", pairs);
                WidgetStore.Notice asVisitor = WidgetStore.notice(c.widget.fiduciaryId, c.visitorLink.policyId);
                JSONArray alsoRuns = new JSONArray();
                if (asVisitor != null) for (String id : LegalBasis.informationOnly(asVisitor.content)) if (c.visitorLink.purposes.contains(id) && !c.closed.contains(id)) alsoRuns.add(id);
                policy.put("also_runs", alsoRuns);
            }
            out.put("policy", policy);
        }
        String userId = subject(c);
        if (userId != null) {
            JSONObject mine = new JSONObject();
            describe(c, mine, held(c, userId));
            if (c.user == null) {
                mine.put("visitor_token", JWTUtil.generateVisitorToken(userId, c.widget.appId));
                out.put("visitor", mine);
            } else {
                mine.put("guardian_required", minor(c, userId));
                out.put("user", mine);
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static JSONObject consent(Context c) throws Refusal, SQLException {
        String userId = subject(c);
        if (userId == null) throw INVALID_TOKEN;
        JSONObject out = new JSONObject();
        out.put("policy_id", c.link == null ? null : c.link.policyId);
        out.put("policy_version", c.notice == null ? null : c.notice.version);
        describe(c, out, held(c, userId));
        return out;
    }

    private static boolean minor(Context c, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            return isMinor(conn, c.widget.fiduciaryId, userId);
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    // --- transfer_visitor -------------------------------------------------------------------

    /** The user token is in the header; the visitor token, which it replaces, in the body. */
    @SuppressWarnings("unchecked")
    private static JSONObject transfer(Context c, JSONObject input) throws Exception {
        if (c.user == null) throw INVALID_TOKEN;
        if (c.visitorLink == null || c.notice == null) throw new Refusal(403, "not_available", "This widget does not copy visitor choices at present.");
        String visitorId = JWTUtil.getVisitorSubject((String) input.get("visitor_token"), c.widget.appId);
        if (visitorId == null) throw new Refusal(409, "invalid_visitor", "This visitor token is no longer valid.");
        SignInTransfer.Result result = SignInTransfer.copy(c.widget.fiduciaryId, c.widget.appId, c.visitorLink, c.link, visitorId, c.user, true,
                new SignInTransfer.Source(LoginRateLimiter.getClientIp(c.req), c.req.getHeader("User-Agent"), c.origin));
        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("copied", result.copied);
        out.put("withdrawn", result.withdrawn);
        out.put("policy_version", c.notice.version);
        describe(c, out, held(c, c.user));
        return out;
    }

    // --- record_consent ---------------------------------------------------------------------

    /**
     * One transaction: purposes switched from on to off go through the withdrawal path, the rest through the record path.
     * A withdrawal of something the visitor holds is applied even when the rest of the request is refused, so that an
     * "off" queued in a browser is never lost to a new policy version or a changed link.
     */
    @SuppressWarnings("unchecked")
    private static void record(Context c, HttpServletResponse res, JSONObject input) throws Exception {
        if (c.link == null || c.notice == null) throw new Refusal(403, "not_available", "This widget does not record choices at present.");
        String token = subject(c);
        boolean first = token == null;
        String requestId = (String) input.get("request_id"), hash = sha256(input.toJSONString());
        JSONArray wanted = (JSONArray) input.get("choices");
        String language = input.get("language") == null ? "en" : (String) input.get("language");
        String ip = LoginRateLimiter.getClientIp(c.req);
        String userAgent = c.req.getHeader("User-Agent");
        if (userAgent != null && userAgent.length() > 500) userAgent = userAgent.substring(0, 500);
        UUID fid = c.widget.fiduciaryId, appId = c.widget.appId;

        if (first && !replayed(appId, requestId)
                && (!LoginRateLimiter.isAllowed("widget-new-day:" + appId, NEW_VISITORS_PER_APP_PER_DAY, DAY)
                || !LoginRateLimiter.isAllowed("widget-new:" + appId + ":" + ip, NEW_VISITORS_PER_ADDRESS_PER_HOUR, HOUR)))
            throw new Refusal(429, "rate_limited", "Too many new visitors. Try again later.");

        String userId = first ? "anon_" + hex(16) : token;
        Set<String> informationOnly = LegalBasis.informationOnly(c.notice.content);
        Set<String> declared = PolicyBlock.purposeIds(PolicyBlock.of(c.notice.content, language));

        PoolDB pool = new PoolDB(); Connection conn = null;
        Refusal refusal = null;
        JSONObject out = new JSONObject();
        JSONArray withdrawn = new JSONArray();
        Consent.Written given = null, taken = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            if (!claim(conn, appId, requestId, userId, hash, first)) {
                conn.rollback();
                replay(conn, res, c, requestId, token, hash);
                return;
            }
            if (!first) PrincipalLock.acquire(conn, fid, userId);
            // Closed while this request waited its turn: signing in copied the choices.
            if (!first && c.user == null && !visitorOpen(conn, fid, userId)) {
                conn.rollback();
                throw INVALID_TOKEN;
            }
            Held held = first ? new Held() : held(conn, c, userId);
            WidgetRules.Plan plan = WidgetRules.plan(wanted, held.entries, held.version, c.notice.version, (String) input.get("action"), Instant.now());
            refusal = elsewhere(c, held) && plan.more ? INVALID_TOKEN
                    : refusal(conn, c, wanted, plan, declared, informationOnly, (String) input.get("policy_version"), userId);
            if (refusal != null && plan.withdrawals.isEmpty()) {
                conn.rollback();
                throw refusal;
            }

            if (first) {
                try (PreparedStatement p = conn.prepareStatement("INSERT INTO data_principal (user_id, fiduciary_id, principal_type, last_seen_at) VALUES (?, ?, 'ANONYMOUS', NOW())")) {
                    p.setString(1, userId);
                    p.setObject(2, fid);
                    p.executeUpdate();
                }
            }
            Consent consent = new Consent();
            if (!plan.withdrawals.isEmpty()) {
                JSONArray ids = new JSONArray();
                ids.addAll(plan.withdrawals);
                taken = consent.withdrawOn(conn, userId, fid, held.policyId, false, ids, ip, userAgent, capture(c),
                        language, appId, c.origin, plan.switchedOff);
                if (taken == null) throw new SQLException("No record to withdraw from");
                withdrawn.addAll(ids);
            }
            if (refusal == null && !plan.records.isEmpty()) {
                JSONObject block = PolicyBlock.of(c.notice.content, language);
                String now = Instant.now().toString();
                for (Object o : plan.records) {
                    JSONObject e = (JSONObject) o;
                    JSONObject purpose = PolicyBlock.purpose(block, e.get("data_point_id"));
                    e.put("purpose_agreed_to", purpose == null ? null : purpose.get("name"));
                    e.put("timestamp_updated", now);
                }
                given = consent.recordOn(conn, userId, fid, c.link.policyId, c.notice.version, c.notice.content, c.notice.jurisdiction, language,
                        "custom", "widget_" + input.get("action"), ip, userAgent, plan.records, appId, null,
                        capture(c), null, c.origin);
            }
            try (PreparedStatement p = conn.prepareStatement("UPDATE data_principal SET last_seen_at = NOW() WHERE fiduciary_id = ? AND user_id = ?")) {
                p.setObject(1, fid);
                p.setString(2, userId);
                p.executeUpdate();
            }

            Held after = held(conn, c, userId);
            out.put("success", refusal == null);
            out.put("policy_version", c.notice.version);
            out.put("withdrawn", withdrawn);
            out.put("choices", choices(c, after.entries));
            if (refusal != null) {
                out.put("error", refusal.code);
                out.put("message", refusal.getMessage());
            }
            int status = refusal == null ? 200 : refusal.status;
            try (PreparedStatement p = conn.prepareStatement("UPDATE widget_requests SET status = ?, result = ?::jsonb WHERE app_id = ? AND request_id = ?")) {
                p.setInt(1, status);
                p.setString(2, out.toJSONString());
                p.setObject(3, appId);
                p.setString(4, requestId);
                p.executeUpdate();
            }
            conn.commit();

            audit(c, userId, "CONSENT_WITHDRAWN", taken);
            audit(c, userId, "CONSENT_GIVEN", given);
            if (c.user == null) out.put("visitor_token", JWTUtil.generateVisitorToken(userId, appId));
            else if (taken != null) SignInTransfer.notifyWithdrawal(fid, userId);
            OutputProcessor.send(res, status, out);
        } finally {
            if (conn != null && !conn.getAutoCommit()) { conn.rollback(); conn.setAutoCommit(true); }
            pool.cleanup(null, null, conn);
        }
    }

    /** What is wrong with the request, apart from withdrawals of what the visitor holds, which nothing blocks. */
    private static Refusal refusal(Connection conn, Context c, JSONArray wanted, WidgetRules.Plan plan, Set<String> declared,
                                   Set<String> informationOnly, String version, String userId) throws SQLException {
        // A child signed in: the widget cannot verify a guardian, so it takes nothing but withdrawals.
        if (c.user != null && plan.more && isMinor(conn, c.widget.fiduciaryId, userId))
            return new Refusal(403, "guardian_required", "Consent for a child has to be given by a parent or guardian.");
        boolean grants = false;
        for (Object o : wanted) {
            String id = (String) ((JSONObject) o).get("purpose_id");
            boolean granted = (Boolean) ((JSONObject) o).get("granted");
            if (plan.withdrawals.contains(id)) continue;
            if (!c.link.purposes.contains(id) || !declared.contains(id)) return new Refusal(403, "purpose_not_linked", "This website is not linked to purpose '" + id + "'.");
            if (informationOnly.contains(id)) return new Refusal(403, "no_choice", "Purpose '" + id + "' does not rest on consent and takes no choice.");
            if (granted && c.closed.contains(id)) return new Refusal(403, "purpose_closed", "Purpose '" + id + "' is closed.");
            grants |= granted;
        }
        if (grants && isMinor(conn, c.widget.fiduciaryId, userId))
            return new Refusal(403, "guardian_required", "Consent for a child has to be given by a parent or guardian.");
        if (plan.more && !c.notice.version.equals(version)) return new Refusal(409, "stale_version", "The notice has changed. Load it again.");
        return null;
    }

    private static boolean replayed(UUID appId, String requestId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT 1 FROM widget_requests WHERE app_id = ? AND request_id = ?");
            p.setObject(1, appId);
            p.setString(2, requestId);
            r = p.executeQuery();
            return r.next();
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** Reserves the request_id for this transaction; a second call with it waits here for the first to finish. */
    private static boolean claim(Connection conn, UUID appId, String requestId, String userId, String hash, boolean first) throws SQLException {
        try (PreparedStatement d = conn.prepareStatement("DELETE FROM widget_requests WHERE ctid IN (SELECT ctid FROM widget_requests " +
                "WHERE app_id = ? AND created_at < NOW() - interval '24 hours' LIMIT 20 FOR UPDATE SKIP LOCKED)")) {
            d.setObject(1, appId);
            d.executeUpdate();
        }
        try (PreparedStatement p = conn.prepareStatement("INSERT INTO widget_requests (app_id, request_id, user_id, body_hash, first_call) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")) {
            p.setObject(1, appId);
            p.setString(2, requestId);
            p.setString(3, userId);
            p.setString(4, hash);
            p.setBoolean(5, first);
            return p.executeUpdate() == 1;
        }
    }

    /**
     * Answers a repeated call with the first result. A first call has no token yet, so the retry that lost the answer gets
     * one here: the request_id and the same body are what show it is the same browser.
     */
    @SuppressWarnings("unchecked")
    private static void replay(Connection conn, HttpServletResponse res, Context c, String requestId, String token, String hash) throws Exception {
        try (PreparedStatement p = conn.prepareStatement("SELECT user_id, body_hash, first_call, status, result::text FROM widget_requests WHERE app_id = ? AND request_id = ?")) {
            p.setObject(1, c.widget.appId);
            p.setString(2, requestId);
            try (ResultSet r = p.executeQuery()) {
                boolean same = r.next() && r.getString(2).equals(hash) && r.getString(5) != null
                        && (token == null ? r.getBoolean(3) : token.equals(r.getString(1)));
                if (!same) throw new Refusal(409, "request_id_used", "That request_id was used for a different request.");
                JSONObject out = (JSONObject) new JSONParser().parse(r.getString(5));
                if (c.user == null) out.put("visitor_token", JWTUtil.generateVisitorToken(r.getString(1), c.widget.appId));
                OutputProcessor.send(res, r.getInt(4), out);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static void audit(Context c, String userId, String action, Consent.Written written) {
        if (written == null) return;
        JSONObject context = new JSONObject();
        context.put("consent_record_id", written.id.toString());
        context.put("policy_id", c.link.policyId);
        context.put("data_point_consents", written.entries);
        context.put("capture_mechanism", capture(c));
        context.put("origin", c.origin);
        new Audit().logEventAsync(userId, c.widget.fiduciaryId, Constants.SERVICE_TYPE_APP, c.widget.appId, action, context.toJSONString());
    }

    private static String capture(Context c) {
        return c.user == null ? CaptureMechanism.WIDGET_ANONYMOUS : CaptureMechanism.WIDGET_AUTHENTICATED;
    }

    private static String hex(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }

    private static String sha256(String text) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte x : MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8))) s.append(String.format("%02x", x & 0xff));
        return s.toString();
    }
}

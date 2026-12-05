package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.util.*;

import java.sql.*;
import java.time.Instant;
import java.util.*;

/**
 * A website visitor who signs in: the website's backend asks for a user token for its widget, and the visitor's choices
 * are copied to the user (see TransferRules), by the widget or, for an App with its own interface, by the client API.
 */
final class SignInTransfer {
    private SignInTransfer() {}

    /** A transfer that is not allowed. */
    static final class Refused extends Exception {
        final int status; final String code;
        Refused(int status, String code, String message) { super(message); this.status = status; this.code = code; }
    }

    /** Where a request came from. */
    static final class Source {
        String ip, userAgent, origin;
        Source(String ip, String userAgent, String origin) {
            this.ip = ip;
            this.userAgent = userAgent != null && userAgent.length() > 500 ? userAgent.substring(0, 500) : userAgent;
            this.origin = origin;
        }
    }

    static final class Result {
        final JSONArray copied = new JSONArray(), withdrawn = new JSONArray();
    }

    // --- client API -------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    static void issueToken(JSONObject input, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        try {
            UUID appId = requireApp(req);
            String userId = userId(input, "user_id");
            WidgetStore.Widget widget = WidgetStore.load(appId);
            if (widget == null || !widget.live() || !widget.serves(AppPurposes.SIGNED_IN) || link(appId, AppPurposes.SIGNED_IN) == null)
                throw new Refused(409, "Conflict", "This App needs an activated widget that serves signed-in users, with a signed-in purpose link.");
            if (isVisitor(widget.fiduciaryId, userId)) throw new Refused(400, "Bad Request", "'user_id' names a website visitor, not a user.");
            JSONObject out = new JSONObject();
            out.put("success", true);
            out.put("widget_token", JWTUtil.generateWidgetUserToken(userId, appId));
            out.put("expires_in", JWTUtil.WIDGET_USER_TOKEN_SECONDS);
            new Audit().logEventAsync(userId, widget.fiduciaryId, Constants.SERVICE_TYPE_APP, appId, "WIDGET_USER_TOKEN_ISSUED", "{}");
            OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
        } catch (Refused e) {
            OutputProcessor.errorResponse(res, e.status, e.code, e.getMessage(), req.getRequestURI());
        }
    }

    @SuppressWarnings("unchecked")
    static void transferForApp(JSONObject input, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        try {
            UUID appId = requireApp(req);
            String visitorId = userId(input, "anonymous_user_id"), userId = userId(input, "user_id");
            WidgetStore.Widget app = WidgetStore.load(appId);
            AppPurposes.Link visitor = link(appId, AppPurposes.VISITOR), signedIn = link(appId, AppPurposes.SIGNED_IN);
            if (app == null || visitor == null || signedIn == null)
                throw new Refused(409, "Conflict", "This App needs both a visitor and a signed-in purpose link.");
            Result result = copy(app.fiduciaryId, appId, visitor, signedIn, visitorId, userId, false,
                    new Source(LoginRateLimiter.getClientIp(req), req.getHeader("User-Agent"), null));
            JSONObject out = new JSONObject();
            out.put("success", true);
            out.put("user_id", userId);
            out.put("copied", result.copied);
            out.put("withdrawn", result.withdrawn);
            OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
        } catch (Refused e) {
            OutputProcessor.errorResponse(res, e.status, e.code, e.getMessage(), req.getRequestURI());
        } catch (ReusedId.Refused e) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", e.getMessage(), req.getRequestURI());
        }
    }

    private static UUID requireApp(HttpServletRequest req) throws SQLException, Refused {
        UUID appId = AppPurposes.callingApp(req);
        if (appId == null) throw new Refused(403, "Forbidden", "Only an App can call this, with its API key and secret.");
        return appId;
    }

    private static String userId(JSONObject input, String key) throws Refused {
        Object v = input.get(key);
        if (!(v instanceof String) || ((String) v).isBlank() || ((String) v).length() > 255) throw new Refused(400, "Bad Request", "'" + key + "' is required, at most 255 characters.");
        return (String) v;
    }

    private static AppPurposes.Link link(UUID appId, String audience) throws SQLException {
        for (AppPurposes.Link l : AppPurposes.links(appId)) if (l.audience.equals(audience)) return l;
        return null;
    }

    private static boolean isVisitor(UUID fid, String userId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            Principal p = principal(conn, fid, userId, false);
            return p != null && p.anonymous;
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    // --- the copy ---------------------------------------------------------------------------

    private static final class Principal {
        boolean anonymous, minor, closed; String transferredTo;
    }

    private static Principal principal(Connection conn, UUID fid, String userId, boolean forUpdate) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT principal_type, age_category, visitor_closed_at, transferred_to_user_id " +
                "FROM data_principal WHERE fiduciary_id = ? AND user_id = ?" + (forUpdate ? " FOR UPDATE" : ""))) {
            p.setObject(1, fid);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return null;
                Principal out = new Principal();
                out.anonymous = "ANONYMOUS".equals(r.getString(1));
                out.minor = "MINOR".equals(r.getString(2));
                out.closed = r.getTimestamp(3) != null;
                out.transferredTo = r.getString(4);
                return out;
            }
        }
    }

    /** The latest answer a principal has given per purpose of one policy, and the record each came from. */
    private static final class Answers {
        final Map<String, JSONObject> entries = new LinkedHashMap<>();
        final Map<String, String[]> from = new HashMap<>();   // record id, policy version, language
        String latestRecord, language;
    }

    private static Answers answers(Connection conn, UUID fid, String userId, String policyId) throws SQLException {
        Answers out = new Answers();
        try (PreparedStatement p = conn.prepareStatement("SELECT id, policy_version, language_selected, data_point_consents::text, created_at " +
                "FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND policy_id = ? ORDER BY created_at")) {
            p.setObject(1, fid);
            p.setString(2, userId);
            p.setString(3, policyId);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    JSONArray stored;
                    try { stored = (JSONArray) new JSONParser().parse(r.getString(4)); }
                    catch (Exception e) { throw new SQLException("Unreadable data_point_consents", e); }
                    out.latestRecord = r.getString(1);
                    out.language = r.getString(3);
                    for (Object o : ConsentDates.completed(stored, r.getTimestamp(5).toInstant())) {
                        JSONObject e = (JSONObject) o;
                        Object id = e.get("data_point_id");
                        if (!(id instanceof String)) continue;
                        out.entries.put((String) id, e);
                        Object under = e.get(ConsentMerge.GIVEN_UNDER);
                        out.from.put((String) id, new String[]{r.getString(1), under == null ? r.getString(2) : under.toString(), r.getString(3)});
                    }
                }
            }
        }
        return out;
    }

    /**
     * Copies a visitor's choices to a user in one transaction: withdrawals take the withdrawal path, the rest are
     * recorded under the signed-in policy, and the visitor is closed. The visitor's own records are not changed.
     * Repeating it for the same user changes nothing more.
     *
     * @param widgetVisitor true when the caller is the widget, which only knows visitors the CMS named itself
     */
    @SuppressWarnings("unchecked")
    static Result copy(UUID fid, UUID appId, AppPurposes.Link visitor, AppPurposes.Link signedIn, String visitorId, String userId,
                       boolean widgetVisitor, Source source) throws SQLException, Refused {
        if (visitorId.equals(userId)) throw new Refused(400, "invalid_request", "The visitor and the user are the same ID.");
        // Read before the transaction takes its connection.
        WidgetStore.Notice notice = WidgetStore.notice(fid, signedIn.policyId);
        if (notice == null) throw new Refused(409, "not_available", "The signed-in policy has no active version.");
        Set<String> closed = new Consent().getClosedPurposes(fid);

        Set<String> informationOnly = LegalBasis.informationOnly(notice.content);
        Set<String> declared = PolicyBlock.purposeIds(PolicyBlock.of(notice.content, null));
        Map<String, String> pairs = new LinkedHashMap<>();
        signedIn.pairs.forEach((mine, theirs) -> {
            if (signedIn.purposes.contains(mine) && declared.contains(mine) && !informationOnly.contains(mine) && visitor.purposes.contains(theirs)) pairs.put(mine, theirs);
        });

        Result result = new Result();
        Consent.Written given = null, taken = null;
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            for (String id : new TreeSet<>(List.of(visitorId, userId))) PrincipalLock.acquire(conn, fid, id);

            Principal from = principal(conn, fid, visitorId, true);
            if (widgetVisitor && (from == null || !from.anonymous)) throw new Refused(409, "invalid_visitor", "There is no such visitor.");
            if (from != null && (from.transferredTo != null ? !from.transferredTo.equals(userId) : from.closed))
                throw new Refused(409, "invalid_visitor", "This visitor has already been closed.");
            Principal to = principal(conn, fid, userId, false);
            if (to != null && to.anonymous) throw new Refused(400, "invalid_request", "The user named is a website visitor.");
            if (to != null && to.minor) throw new Refused(403, "guardian_required", "Consent for a child has to be given by a parent or guardian.");

            Answers theirs = answers(conn, fid, visitorId, visitor.policyId);
            if (from == null || theirs.latestRecord == null) {
                if (!widgetVisitor) throw new Refused(404, "Not Found", "Nothing is recorded for that visitor under this App's visitor policy.");
            }
            Answers mine = answers(conn, fid, userId, signedIn.policyId);
            TransferRules.Plan plan = TransferRules.plan(pairs, theirs.entries, mine.entries, closed, Instant.now());
            String language = theirs.language == null ? "en" : theirs.language;

            Consent consent = new Consent();
            if (!plan.withdrawals.isEmpty()) {
                JSONArray ids = new JSONArray();
                ids.addAll(plan.withdrawals);
                taken = consent.withdrawOn(conn, userId, fid, signedIn.policyId, false, ids, source.ip, source.userAgent,
                        CaptureMechanism.TRANSFERRED_FROM_VISITOR, language, appId, source.origin, new HashSet<>(plan.withdrawals));
                if (taken == null) throw new SQLException("No record to withdraw from");
                source(conn, taken.id, theirs.latestRecord);
                result.withdrawn.addAll(ids);
            }
            if (!plan.copies.isEmpty()) {
                JSONObject block = PolicyBlock.of(notice.content, language);
                String now = Instant.now().toString();
                JSONArray entries = new JSONArray();
                Map<Object, String> collectedSince = new HashMap<>();
                for (TransferRules.Copy c : plan.copies) {
                    JSONObject e = new JSONObject();
                    JSONObject purpose = PolicyBlock.purpose(block, c.purpose);
                    String[] origin = theirs.from.get(c.visitorPurpose);
                    e.put("data_point_id", c.purpose);
                    e.put("consent_granted", c.granted);
                    e.put("purpose_agreed_to", purpose == null ? null : purpose.get("name"));
                    e.put("timestamp_updated", now);
                    if (c.switchedOff) e.put(ConsentMerge.SWITCHED_OFF, true);
                    e.put(ConsentMerge.TRANSFERRED_FROM, origin[0]);
                    e.put(ConsentMerge.GIVEN_ON_POLICY, visitor.policyId);
                    e.put(ConsentMerge.GIVEN_ON_VERSION, origin[1]);
                    e.put(ConsentMerge.GIVEN_IN_LANGUAGE, origin[2]);
                    if (c.collectedAt != null) collectedSince.put(c.purpose, c.collectedAt);
                    entries.add(e);
                    result.copied.add(c.purpose);
                }
                given = consent.recordOn(conn, userId, fid, signedIn.policyId, notice.version, notice.content, notice.jurisdiction, language,
                        "custom", "visitor_transfer", source.ip, source.userAgent, entries, appId, null,
                        CaptureMechanism.TRANSFERRED_FROM_VISITOR, null, source.origin, collectedSince);
                source(conn, given.id, theirs.latestRecord);
            }
            if (from != null) {
                try (PreparedStatement p = conn.prepareStatement("UPDATE data_principal SET visitor_closed_at = COALESCE(visitor_closed_at, NOW()), " +
                        "transferred_to_user_id = ? WHERE fiduciary_id = ? AND user_id = ?")) {
                    p.setString(1, userId);
                    p.setObject(2, fid);
                    p.setString(3, visitorId);
                    p.executeUpdate();
                }
            }
            conn.commit();
        } finally {
            if (conn != null && !conn.getAutoCommit()) { conn.rollback(); conn.setAutoCommit(true); }
            pool.cleanup(null, null, conn);
        }

        audit(fid, appId, userId, visitorId, "CONSENT_WITHDRAWN", signedIn.policyId, taken);
        audit(fid, appId, userId, visitorId, "CONSENT_GIVEN", signedIn.policyId, given);
        if (taken != null) notifyWithdrawal(fid, userId);
        return result;
    }

    private static void source(Connection conn, UUID record, String visitorRecord) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("UPDATE consent_records SET source_record_id = ? WHERE id = ?")) {
            p.setObject(1, UUID.fromString(visitorRecord));
            p.setObject(2, record);
            p.executeUpdate();
        }
    }

    /** The same notice the user gets for any other withdrawal. */
    static void notifyWithdrawal(UUID fid, String userId) {
        try {
            new org.tsicoop.dpdpcms.ces.CESService().insertNotification("PRINCIPAL", userId, fid.toString(), Constants.NOTIF_WITHDRAWAL_ACK);
        } catch (SQLException e) {
            e.printStackTrace(); // a notification failure does not undo the withdrawal
        }
    }

    @SuppressWarnings("unchecked")
    private static void audit(UUID fid, UUID appId, String userId, String visitorId, String action, String policyId, Consent.Written written) {
        if (written == null) return;
        JSONObject context = new JSONObject();
        context.put("consent_record_id", written.id.toString());
        context.put("policy_id", policyId);
        context.put("data_point_consents", written.entries);
        context.put("capture_mechanism", CaptureMechanism.TRANSFERRED_FROM_VISITOR);
        context.put("visitor_id", visitorId);
        new Audit().logEventAsync(userId, fid, Constants.SERVICE_TYPE_APP, appId, action, context.toJSONString());
    }
}

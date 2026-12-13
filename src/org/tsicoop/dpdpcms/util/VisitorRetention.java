package org.tsicoop.dpdpcms.util;

import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.sql.*;
import java.util.*;

/**
 * Deletes anonymous website visitors who have not saved a choice or come back for the number of days the DPO set on the
 * App's widget. A visitor whose choices were copied to a user is never deleted, because the user's record points back to
 * them; neither is one under a legal hold, or tied to a grievance, an open rights request or an unresolved breach. The
 * visitor's consent records and principal entry go; the audit ledger cannot be changed and stays.
 */
public final class VisitorRetention {
    private VisitorRetention() {}

    private static final int BATCH = 500, MAX_PER_APP_PER_RUN = 50_000;

    /** The visitors of one App who may be deleted. Parameters: fiduciary, App, App, days, days. */
    private static final String DUE =
            "FROM data_principal d WHERE d.fiduciary_id = ? AND d.principal_type = 'ANONYMOUS' " +
            "AND d.transferred_to_user_id IS NULL AND d.visitor_closed_at IS NULL " +
            // The visitor's records are this App's: another App's setting never removes them.
            "AND EXISTS (SELECT 1 FROM consent_records c WHERE c.fiduciary_id = d.fiduciary_id AND c.user_id = d.user_id AND c.app_id = ?) " +
            "AND NOT EXISTS (SELECT 1 FROM consent_records c WHERE c.fiduciary_id = d.fiduciary_id AND c.user_id = d.user_id AND c.app_id <> ?) " +
            "AND GREATEST(d.created_at, COALESCE(d.last_seen_at, d.created_at)) < NOW() - make_interval(days => ?) " +
            "AND NOT EXISTS (SELECT 1 FROM consent_records c WHERE c.fiduciary_id = d.fiduciary_id AND c.user_id = d.user_id AND c.created_at >= NOW() - make_interval(days => ?)) " +
            "AND NOT EXISTS (SELECT 1 FROM consent_records c JOIN consent_records u ON u.source_record_id = c.id WHERE c.fiduciary_id = d.fiduciary_id AND c.user_id = d.user_id) " +
            "AND NOT EXISTS (SELECT 1 FROM legal_holds h WHERE h.fiduciary_id = d.fiduciary_id AND h.user_id = d.user_id AND h.released_at IS NULL AND h.valid_until > NOW()) " +
            // A grievance that names one of the records keeps them even after it is closed: it is evidence for the complaint.
            "AND NOT EXISTS (SELECT 1 FROM grievances g WHERE g.fiduciary_id = d.fiduciary_id AND g.user_id = d.user_id AND g.status NOT IN ('RESOLVED', 'CLOSED')) " +
            "AND NOT EXISTS (SELECT 1 FROM consent_records c JOIN grievances g ON g.consent_record_id = c.id WHERE c.fiduciary_id = d.fiduciary_id AND c.user_id = d.user_id) " +
            "AND NOT EXISTS (SELECT 1 FROM rights_requests r WHERE r.fiduciary_id = d.fiduciary_id AND r.user_id = d.user_id AND r.status IN ('NEW', 'IN_PROGRESS')) " +
            "AND NOT EXISTS (SELECT 1 FROM breach_affected_principals a JOIN breach_incidents b ON b.id = a.breach_id " +
            "WHERE b.fiduciary_id = d.fiduciary_id AND a.user_id = d.user_id AND b.status <> 'RESOLVED') ";

    /** The other rows that name the visitor and have no purpose without them (see ErasureTargets). */
    private static final String[] ALSO = {
            "DELETE FROM consent_validations WHERE fiduciary_id = ? AND user_id = ?",
            "DELETE FROM notifications WHERE fiduciary_id = ? AND recipient_type = 'PRINCIPAL' AND recipient_id = ?",
            "DELETE FROM retention_reviews WHERE fiduciary_id = ? AND user_id = ?",
            "DELETE FROM consent_records WHERE fiduciary_id = ? AND user_id = ?",
            "DELETE FROM data_principal WHERE fiduciary_id = ? AND user_id = ?"
    };

    private static final class Setting {
        UUID appId, fiduciaryId; int days;
    }

    /** Applies every App's setting. An App or widget that has been switched off keeps its setting. @return visitors deleted */
    public static int sweep() throws SQLException {
        List<Setting> settings = new ArrayList<>();
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT w.app_id, a.fiduciary_id, w.anonymous_retention_days FROM widget_settings w " +
                    "JOIN apps a ON a.id = w.app_id WHERE w.anonymous_retention_days IS NOT NULL");
            r = p.executeQuery();
            while (r.next()) {
                Setting s = new Setting();
                s.appId = (UUID) r.getObject(1); s.fiduciaryId = (UUID) r.getObject(2); s.days = r.getInt(3);
                settings.add(s);
            }
        } finally {
            pool.cleanup(r, p, conn);
        }
        int total = 0;
        for (Setting s : settings) {
            try {
                total += sweepApp(s);
            } catch (SQLException e) {
                System.err.println("[VisitorRetention] App " + s.appId + " failed: " + e.getMessage()); // the others still run
            }
        }
        return total;
    }

    private static int sweepApp(Setting s) throws SQLException {
        int deleted = 0;
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            while (deleted < MAX_PER_APP_PER_RUN) {
                List<String> found = new ArrayList<>();
                try (PreparedStatement p = conn.prepareStatement("SELECT d.user_id " + DUE + "LIMIT " + BATCH)) {
                    bind(p, s, 1);
                    try (ResultSet r = p.executeQuery()) { while (r.next()) found.add(r.getString(1)); }
                }
                int now = 0;
                for (String userId : found) if (delete(conn, s, userId)) now++;
                deleted += now;
                if (found.size() < BATCH || now == 0) break;
            }
        } finally {
            pool.cleanup(null, null, conn);
            if (deleted > 0) new Audit().logEventAsync("APP", s.fiduciaryId, Constants.SERVICE_TYPE_SYSTEM, null,
                    "ANONYMOUS_VISITORS_DELETED", "app=" + s.appId + " count=" + deleted + " inactive_days=" + s.days);
        }
        return deleted;
    }

    private static int bind(PreparedStatement p, Setting s, int i) throws SQLException {
        p.setObject(i++, s.fiduciaryId);
        p.setObject(i++, s.appId);
        p.setObject(i++, s.appId);
        p.setInt(i++, s.days);
        p.setInt(i++, s.days);
        return i;
    }

    /** One visitor, one transaction, checked again: a save, a return or a hold may have arrived since the list was read. */
    private static boolean delete(Connection conn, Setting s, String userId) throws SQLException {
        conn.setAutoCommit(false);
        try {
            PrincipalLock.acquire(conn, s.fiduciaryId, userId);
            // Locking the row first makes a returning visit wait, or be seen by the check that follows.
            try (PreparedStatement p = conn.prepareStatement("SELECT 1 FROM data_principal WHERE fiduciary_id = ? AND user_id = ? FOR UPDATE")) {
                p.setObject(1, s.fiduciaryId);
                p.setString(2, userId);
                p.execute();
            }
            try (PreparedStatement p = conn.prepareStatement("SELECT 1 " + DUE + "AND d.user_id = ?")) {
                p.setString(bind(p, s, 1), userId);
                try (ResultSet r = p.executeQuery()) {
                    if (!r.next()) { conn.rollback(); return false; }
                }
            }
            try (PreparedStatement p = conn.prepareStatement("DELETE FROM widget_requests WHERE app_id = ? AND user_id = ?")) {
                p.setObject(1, s.appId);
                p.setString(2, userId);
                p.executeUpdate();
            }
            ConsentChange.allow(conn);
            for (String sql : ALSO) {
                try (PreparedStatement p = conn.prepareStatement(sql)) {
                    p.setObject(1, s.fiduciaryId);
                    p.setString(2, userId);
                    p.executeUpdate();
                }
            }
            conn.commit();
            return true;
        } catch (SQLException e) {
            conn.rollback();
            throw e;
        } finally {
            conn.setAutoCommit(true);
        }
    }
}

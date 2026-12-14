package org.tsicoop.dpdpcms.job;

import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.WebListener;
import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.util.MinorConsentAudit;
import org.tsicoop.dpdpcms.framework.SystemConfig;
import org.tsicoop.dpdpcms.framework.WebhookDispatcher;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.sql.*;
import java.sql.Date;
import java.time.*;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * JobManager orchestrates background tasks like CES and Bulk Exports.
 * It uses a single executor thread to process jobs sequentially from the 'jobs' table.
 */
@WebListener
public class JobManager implements ServletContextListener {

    private ScheduledExecutorService scheduler;
    private volatile boolean running = true;
    private static final String EXPORT_DIR = System.getenv("TSI_EXPORT_PATH") != null
            ? System.getenv("TSI_EXPORT_PATH")
            : "/var/lib/tsi/exports/";
    private static final int BATCH_SIZE = 10; // Fixed number of principals to fetch at a time
    private static final String NIGHTLY_CES_JOB_NAME = "CES_NIGHTLY_FULL";
    private static final String AUDIT_VERIFY_JOB_NAME = "AUDIT_CHAIN_VERIFY";
    private static final String NOMINATION_SWEEP_JOB_NAME = "NOMINATION_SWEEP";
    private static final String PURGE_SLA_JOB_NAME = "PURGE_SLA_SWEEP";
    private static final String VISITOR_RETENTION_JOB_NAME = "VISITOR_RETENTION_SWEEP";

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        System.out.println("TSI DPDP CMS: Starting Background Job Manager...");

        // Ensure export directory exists
        File dir = new File(EXPORT_DIR);
        if (!dir.exists()) dir.mkdirs();

        // Single thread is enough to prevent concurrent DB lock contention
        scheduler = Executors.newSingleThreadScheduledExecutor();

        // Schedule the polling task every 2 minutes
        scheduler.scheduleAtFixedRate(this::checkAndExecuteJobs, 1, 2, TimeUnit.MINUTES);

        // Retries failed webhook deliveries with backoff (its own thread: it must not wait behind long jobs)
        WebhookDispatcher.startRetryWorker();
    }

    private void checkAndExecuteJobs() {
        try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) { // jobs serve every organisation
            runDueJobs();
        }
    }

    private void runDueJobs() {
        saveAuditCheckpoint();
        runDailyRecordCheck();
        Heartbeat.beat();
        try {
            scheduleNightlyFullRun();
            runDailyAuditVerification();
            runDailyNominationSweep();
            runLegalHoldSweep();
            runBoardDeadlineSweep();
            runDailyPurgeSlaSweep();
            runDailyVisitorRetention();
            processNextPendingJob();
            new Audit().logEvents();
            runFailedLoginCheck();
        } catch (Exception e) {
            System.err.println("[JobManager] Periodic run failed: " + e.getMessage());
        }
    }



    /**
     * Atomically claims today's nightly run via job_schedule_state so that
     * concurrent app instances don't double-schedule, and so a run missed
     * during downtime is caught up on the next poll rather than skipped
     * (no longer gated to the 00:00 hour).
     */
    private boolean claimNightlyRun(Connection conn, LocalDate today) throws SQLException {
        return claimDailyRun(conn, NIGHTLY_CES_JOB_NAME, today);
    }

    private boolean claimDailyRun(Connection conn, String jobName, LocalDate today) throws SQLException {
        String claimSql = "INSERT INTO job_schedule_state (job_name, last_run_date) VALUES (?, ?) " +
                "ON CONFLICT (job_name) DO UPDATE SET last_run_date = EXCLUDED.last_run_date " +
                "WHERE job_schedule_state.last_run_date < EXCLUDED.last_run_date " +
                "RETURNING last_run_date";
        try (PreparedStatement pstmt = conn.prepareStatement(claimSql)) {
            pstmt.setString(1, jobName);
            pstmt.setObject(2, today);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next();
            }
        }
    }

    /** Every cycle: alert when failed logins pass FAILED_LOGIN_ALERT_THRESHOLD in 15 minutes (see SecurityAlerts). */
    private void runFailedLoginCheck() {
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            org.tsicoop.dpdpcms.util.SecurityAlerts.checkFailedLogins(conn,
                    org.tsicoop.dpdpcms.util.SecurityAlerts.threshold(System.getenv("FAILED_LOGIN_ALERT_THRESHOLD")), java.time.LocalDateTime.now());
        } catch (Exception e) {
            System.err.println("[JobManager] Failed-login check failed: " + e.getMessage());
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
    }

    /** Every cycle: raise the "Board deadline due soon" and "missed" alerts (each only once per breach). */
    private void runBoardDeadlineSweep() {
        try {
            int[] r = org.tsicoop.dpdpcms.service.v1.Breach.sweepBoardDeadlines();
            if (r[0] + r[1] > 0) System.out.println("[JobManager] Board deadline sweep: " + r[0] + " due soon, " + r[1] + " missed.");
        } catch (Exception e) {
            System.err.println("[JobManager] Board deadline sweep failed: " + e.getMessage());
        }
    }

    /** Every cycle (cheap and safe to repeat): end legal holds whose period has run out and resume the purges they deferred. */
    private void runLegalHoldSweep() {
        try {
            int[] r = org.tsicoop.dpdpcms.service.v1.Compliance.sweepLegalHolds();
            if (r[0] + r[1] > 0) System.out.println("[JobManager] Legal hold sweep: " + r[0] + " hold(s) ended, " + r[1] + " purge(s) resumed.");
        } catch (Exception e) {
            System.err.println("[JobManager] Legal hold sweep failed: " + e.getMessage());
        }
    }

    /** Once a day, only when PURGE_COMPLETION_SLA_DAYS is configured: flag purges that are still unconfirmed past the limit. */
    private void runDailyPurgeSlaSweep() {
        if (org.tsicoop.dpdpcms.util.PurgeRules.slaDays(System.getenv("PURGE_COMPLETION_SLA_DAYS")) == null) return;
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            if (!claimDailyRun(conn, PURGE_SLA_JOB_NAME, LocalDate.now())) return;
        } catch (Exception e) {
            System.err.println("[JobManager] Purge SLA sweep claim failed: " + e.getMessage());
            return;
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        try {
            int n = org.tsicoop.dpdpcms.service.v1.Compliance.sweepPurgeSla();
            System.out.println("[JobManager] Purge SLA sweep: " + n + " purge(s) newly flagged.");
        } catch (Exception e) {
            System.err.println("[JobManager] Purge SLA sweep failed: " + e.getMessage());
        }
    }

    /** Once a day: delete anonymous website visitors past the retention period set on their App's widget. */
    private void runDailyVisitorRetention() {
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            if (!claimDailyRun(conn, VISITOR_RETENTION_JOB_NAME, LocalDate.now())) return;
        } catch (Exception e) {
            System.err.println("[JobManager] Visitor retention claim failed: " + e.getMessage());
            return;
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        try {
            int n = org.tsicoop.dpdpcms.util.VisitorRetention.sweep();
            if (n > 0) System.out.println("[JobManager] Visitor retention: " + n + " anonymous visitor(s) deleted.");
        } catch (Exception e) {
            System.err.println("[JobManager] Visitor retention failed: " + e.getMessage());
        }
    }

    /** Once a day: expire nominations past their end date and activate those whose start date has arrived. */
    private void runDailyNominationSweep() {
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            if (!claimDailyRun(conn, NOMINATION_SWEEP_JOB_NAME, LocalDate.now())) return;
        } catch (Exception e) {
            System.err.println("[JobManager] Nomination sweep claim failed: " + e.getMessage());
            return;
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        try {
            int[] r = org.tsicoop.dpdpcms.service.v1.Rights.sweepNominations();
            System.out.println("[JobManager] Nomination sweep: " + r[0] + " expired, " + r[1] + " activated.");
        } catch (Exception e) {
            System.err.println("[JobManager] Nomination sweep failed: " + e.getMessage());
        }
    }

    /** Once a day: compares the active consent records with their audit entries, on the audit thread. */
    private void runDailyRecordCheck() {
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            if (!claimDailyRun(conn, "CONSENT_RECORD_CHECK", LocalDate.now())) return;
        } catch (Exception e) {
            System.err.println("[JobManager] Record check claim failed: " + e.getMessage());
            return;
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        AUDIT_VERIFIER.execute(() -> {
            try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) {
                new Audit().logEvents();
                org.tsicoop.dpdpcms.util.RecordCheck.run(org.tsicoop.dpdpcms.util.RecordCheck.GRACE);
            } catch (Exception e) {
                System.err.println("[JobManager] Record check failed: " + e.getMessage());
            }
        });
    }

    /** The day's first run notes where the audit chain stands; later runs that day change nothing. */
    private void saveAuditCheckpoint() {
        try {
            new Audit().saveCheckpoint();
        } catch (Exception e) {
            System.err.println("[JobManager] Audit checkpoint failed: " + e.getMessage());
        }
    }

    /**
     * Once a day (claimed across instances like the nightly CES run) walks the audit hash chain and
     * stores the verdict in audit_chain_verifications. A BROKEN verdict is logged loudly and shown on
     * the console audit page.
     */
    private void runDailyAuditVerification() {
        PoolDB pool = null;
        Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            if (!claimDailyRun(conn, AUDIT_VERIFY_JOB_NAME, LocalDate.now())) return;
        } catch (Exception e) {
            System.err.println("[JobManager] Audit verification claim failed: " + e.getMessage());
            return;
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        // The walk reads every audit row, so it runs on its own thread: on a large chain it must not hold up
        // the export and CES jobs that share the scheduler thread.
        AUDIT_VERIFIER.execute(() -> {
            try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) {
                Audit audit = new Audit();
                audit.logEvents();
                org.tsicoop.dpdpcms.util.AuditChain.Result r = audit.verifyChain();
                audit.recordVerification(r, "JOB");
                if (r.intact()) {
                    System.out.println("[JobManager] Audit chain INTACT (" + r.rowsChecked + " rows).");
                } else {
                    System.err.println("[JobManager] ALERT: AUDIT CHAIN BROKEN. First bad row id=" + r.firstBreakId + " seq=" + r.firstBreakSeq);
                }
            } catch (Exception e) {
                System.err.println("[JobManager] Audit verification failed: " + e.getMessage());
            }
        });
    }

    private static final java.util.concurrent.ExecutorService AUDIT_VERIFIER = java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "audit-chain-verifier");
        t.setDaemon(true);
        return t;
    });

    /**
     * Checks if today's nightly run hasn't been claimed yet, and if so,
     * fetches all active fiduciaries and inserts a CES FULL job for each.
     */
    private void scheduleNightlyFullRun() {
        LocalDate today = LocalDate.now();

        PoolDB pool = null;
        Connection conn = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();

            if (!claimNightlyRun(conn, today)) {
                return; // Already claimed by this or another instance for today
            }

            System.out.println("[JobManager] Initiating Nightly Full CES Run for: " + today);

            // 1. Fetch all active Fiduciary IDs
            List<UUID> activeFiduciaries = new ArrayList<>();
            // Assuming 'status' column exists or similar active check, defaulting to all for now
            String fidSql = "SELECT id FROM fiduciaries where status='ACTIVE'";
            try (Statement stmt = conn.createStatement();
                 ResultSet rs = stmt.executeQuery(fidSql)) {
                while (rs.next()) {
                    activeFiduciaries.add((UUID) rs.getObject("id"));
                }
            }

            if (activeFiduciaries.isEmpty()) {
                System.out.println("[JobManager] No active fiduciaries found. Skipping scheduling.");
                return;
            }

            // 2. Insert CES Job for each Fiduciary
            String insertSql = "INSERT INTO jobs (id, job_type, subtype, status, fiduciary_id, created_at) VALUES (?, 'CES', 'FULL', 'PENDING', ?, NOW())";
            int scheduledCount = 0;

            try (PreparedStatement pstmt = conn.prepareStatement(insertSql)) {
                for (UUID fid : activeFiduciaries) {
                    pstmt.setObject(1, UUID.randomUUID());
                    pstmt.setObject(2, fid);
                    pstmt.addBatch();
                    scheduledCount++;
                }
                pstmt.executeBatch();
            }

            System.out.println("[JobManager] Nightly jobs successfully queued for " + scheduledCount + " fiduciaries.");

        } catch (SQLException e) {
            System.err.println("[JobManager] Failed to schedule nightly job batch: " + e.getMessage());
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
    }

    private void processNextPendingJob() {
        PoolDB pool = null;
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        UUID jobId = null;
        UUID fiduciaryId = null;
        String type = null;
        String subtype = null;
        Date startDate = null;
        Date endDate = null;
        String inputPayload = null;
        boolean pending = false;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();

            // Fetch the oldest pending job
            String selectSql = "SELECT * FROM jobs WHERE status = 'PENDING' ORDER BY created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED";
            pstmt = conn.prepareStatement(selectSql);
            rs = pstmt.executeQuery();

            if (rs.next()) {
                jobId = (UUID) rs.getObject("id");
                fiduciaryId = (UUID) rs.getObject("fiduciary_id");
                type = rs.getString("job_type");
                subtype = rs.getString("subtype");
                startDate = rs.getDate("start_date");
                endDate = rs.getDate("end_date");
                inputPayload = rs.getString("input_payload");
                pending = true;
            }
        } catch (Exception e) {
            System.err.println("[JobManager] DB Polling error: " + e.getMessage());
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, conn);
        }

        if(pending) {
            updateJobStatus(jobId, "RUNNING", null);

            try {
                if ("CES".equalsIgnoreCase(type)) {
                    executeCESJob(fiduciaryId, subtype);
                } else if ("EXPORT".equalsIgnoreCase(type)) {
                    executeExportJob(fiduciaryId, jobId, subtype, startDate, endDate);
                } else if ("BREACH_NOTIFY".equalsIgnoreCase(type)) {
                    executeBreachNotifyJob(fiduciaryId, UUID.fromString(subtype), inputPayload);
                }
                updateJobStatus(jobId, "COMPLETED", EXPORT_DIR + jobId + ".csv");
            } catch (Exception jobEx) {
                updateJobStatus(jobId, "FAILED", jobEx.getMessage());
            }
        }
    }

    /**
     * Parses an uploaded single-column CSV of affected principal IDs and notifies each
     * one, recording them against the breach and reconciling the affected-principal
     * count. Runs off the request thread so a large CSV can't time out report_breach.
     */
    private void executeBreachNotifyJob(UUID fiduciaryId, UUID breachId, String csvPayload) throws SQLException {
        if (csvPayload == null || csvPayload.trim().isEmpty()) return;

        List<String> userIds = new ArrayList<>();
        for (String line : csvPayload.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty()) userIds.add(trimmed);
        }
        if (userIds.isEmpty()) return;

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        String notificationType = null;

        try {
            conn = pool.getConnection();

            pstmt = conn.prepareStatement("SELECT notification_type FROM breach_incidents WHERE id = ?");
            pstmt.setObject(1, breachId);
            rs = pstmt.executeQuery();
            if (rs.next()) notificationType = rs.getString("notification_type");
            rs.close();
            pstmt.close();
            if (notificationType == null) notificationType = "BREACH_NOTIFICATION";

            pstmt = conn.prepareStatement(
                    "INSERT INTO breach_affected_principals (breach_id, user_id) VALUES (?, ?) " +
                            "ON CONFLICT (breach_id, user_id) DO NOTHING");
            for (String userId : userIds) {
                pstmt.setObject(1, breachId);
                pstmt.setString(2, userId);
                pstmt.addBatch();
            }
            pstmt.executeBatch();
            pstmt.close();

            pstmt = conn.prepareStatement(
                    "UPDATE breach_incidents SET affected_principal_count = " +
                            "(SELECT COUNT(*) FROM breach_affected_principals WHERE breach_id = ?), last_updated_at = NOW() WHERE id = ?");
            pstmt.setObject(1, breachId);
            pstmt.setObject(2, breachId);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }

        CESService cesService = new CESService();
        for (String userId : userIds) {
            try {
                cesService.insertNotification("PRINCIPAL", userId, fiduciaryId.toString(), notificationType, breachId);
            } catch (SQLException e) {
                e.printStackTrace(); // One failed notification must not fail the rest of the batch
            }
        }

        new Audit().logEventAsync("SYSTEM", fiduciaryId, org.tsicoop.dpdpcms.util.Constants.SERVICE_TYPE_SYSTEM, null,
                "BREACH_CSV_NOTIFIED", "breach_id=" + breachId + " principals=" + userIds.size());
    }

    private void executeCESJob(UUID fiduciaryId, String target) {
        System.out.println("[JobManager] Executing Compliance Enforcement Run at "+ LocalDateTime.now()+" Target:"+target+" Pool Status:"+PoolDB.getPoolStatus());
        this.enforce(fiduciaryId, target);
    }

    public void enforce(UUID fiduciaryId, String target) {
        JSONObject principal = null;
        CESService cesService = null;
        try {
            cesService = new CESService();
            // 1. Iterate through all active data principals in batches
            int offset = 0;
            boolean hasMore = true;

            while (hasMore) {
                List<JSONObject> principals = cesService.getPrincipalsBatch(fiduciaryId, target, BATCH_SIZE, offset);

                if (principals.isEmpty()) {
                    hasMore = false;
                } else {
                    Iterator<JSONObject> it = principals.iterator();
                    while(it.hasNext()){
                        principal = (JSONObject) it.next();
                        //System.out.println(principal);
                        // Identify and execute necessary purge requests
                        cesService.processPrincipal(   (String) principal.get("fiduciary_id"),
                                (String) principal.get("user_id"),
                                (Timestamp) principal.get("last_ces_run"),
                                (String) principal.get("consent_mechanism"));
                    }
                    offset += BATCH_SIZE;
                    //System.out.println("Processed batch ending at offset: " + offset);
                }
            }
            //System.out.println("CES execution completed successfully at " + LocalDateTime.now());
        } catch (Exception e) {
            e.printStackTrace();
            throw new RuntimeException("Compliance Batch failed due to Database Error: " + e.getMessage(), e);
        }
    }

    /**
     * Returns a java.sql.Date representing the next day of the given date.
     * Uses the local time zone via Calendar.
     * * @param currentDate The starting java.sql.Date
     * @return java.sql.Date representing (currentDate + 1 day)
     */

    public static java.sql.Date getNextDate(java.sql.Date currentDate) {
        if (currentDate == null) {
            return null;
        }

        // Use Calendar to handle month/year transitions (e.g., Dec 31 to Jan 1)
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.setTime(currentDate);
        cal.add(java.util.Calendar.DATE, 1);

        return new java.sql.Date(cal.getTimeInMillis());
    }

    private void executeExportJob(UUID fiduciaryId, UUID jobId, String subtype, Date start, Date end) throws Exception {
        System.out.println("[JobManager] Executing Export: " + subtype+"-"+start+"-"+end);
        String sql = "";

        // Define SQL based on subtype
        switch (subtype.toUpperCase()) {
            case "CONSENT":
                sql = "SELECT user_id as principal, policy_id, jurisdiction, language_selected as language, consent_mechanism as action, capture_mechanism, origin as web_address, ip_address, user_agent, data_point_consents as consents, is_active_consent as active, created_at, last_updated_at, verification_log_id FROM consent_records WHERE fiduciary_id=? AND timestamp BETWEEN ? AND ?";
                break;
            case "PRINCIPAL":
                sql = "SELECT user_id as principal, created_at, last_consent_mechanism as last_action, last_ces_run FROM data_principal WHERE fiduciary_id=? AND created_at BETWEEN ? AND ?";
                break;
            case "COMPLIANCE":
                sql = "SELECT pr.user_id, pr.purpose_id, COALESCE(a.name, 'No Linked Processor') AS name, pr.trigger_event, pr.status, pr.initiated_at, pr.details FROM purge_requests pr LEFT JOIN apps a ON pr.app_id = a.id WHERE pr.fiduciary_id=? AND pr.initiated_at BETWEEN ? AND ?";
                break;
            case "GRIEVANCE":
                sql = "SELECT user_id as principal, type, subject, description, submission_timestamp, status, resolution_details FROM grievances WHERE fiduciary_id=? AND submission_timestamp BETWEEN ? AND ?";
                break;
            case "AUDIT":
                sql = "SELECT timestamp, user_id as principal, audit_action as action, context_details FROM audit_logs WHERE fiduciary_id=? AND timestamp BETWEEN ? AND ?";
                break;
            case "PARENT_CONSENT":
                sql = "SELECT id, verified_at, child_principal_id as principal, guardian_principal_id as guardian, verification_mechanism, provider_name, verification_ref_id, proof_metadata, relationship, appointing_authority, order_reference, order_date, valid_until FROM parental_verification_logs WHERE fiduciary_id=? AND verified_at BETWEEN ? AND ?";
                break;
            case "GUARDIAN_ACTIONS":
                sql = org.tsicoop.dpdpcms.util.GuardianActions.REPORT_SQL;
                break;
            case "MINOR_GUARDIAN_AUDIT":
                // Non-OK findings first, then newest consents first; period filters on consent time
                sql = "SELECT * FROM (" + MinorConsentAudit.ROWS_SQL + " AND cr.timestamp BETWEEN ? AND ?) t " +
                      "ORDER BY (finding = 'OK'), consent_timestamp DESC";
                break;
            case "NOTIFICATION_LOG":
                // One row per notification: who, what kind, when, read or not, and the message text that
                // was saved when it was created (message_snapshot is NULL for rows from before db/17).
                sql = "SELECT n.created_at, n.recipient_type, n.recipient_id AS recipient, n.notification_type, " +
                      "n.read_at, n.breach_id, n.message_snapshot->>'en' AS message_en, n.message_snapshot::text AS message_all_languages " +
                      "FROM notifications n WHERE n.fiduciary_id=? AND n.created_at BETWEEN ? AND ? ORDER BY n.created_at";
                break;
            case "ADMIN_LOGS":
                sql = "SELECT timestamp, user_id as user, audit_action as action, context_details as details FROM audit_logs WHERE service_type='ADMIN_CONSOLE' AND fiduciary_id=? AND timestamp BETWEEN ? AND ? ORDER BY timestamp asc";
                break;
            case "ROPA_REPORT":
                sql = "SELECT r.activity_name, r.source_purpose_id as purpose_id, r.purpose, r.legal_basis, " +
                      "cp.id as policy_id, " +
                      "cr.user_id as data_principal, cr.consent_status_general as consent_status, " +
                      "cr.consent_mechanism, " +
                      "cr.timestamp as consent_timestamp, cr.jurisdiction, cr.language_selected " +
                      "FROM ropa_entries r " +
                      "JOIN consent_policies cp ON r.linked_policy_ids @> jsonb_build_array(cp.id) " +
                      "JOIN LATERAL (" +
                      "  SELECT DISTINCT ON (cri.user_id) cri.user_id, cri.consent_status_general, cri.consent_mechanism, " +
                      "         cri.timestamp, cri.jurisdiction, cri.language_selected " +
                      "  FROM consent_records cri, jsonb_array_elements(cri.data_point_consents) AS dp " +
                      "  WHERE cri.policy_id = cp.id AND cri.fiduciary_id = r.fiduciary_id " +
                      "    AND dp->>'data_point_id' = r.source_purpose_id " +
                      "  ORDER BY cri.user_id, cri.created_at DESC" +
                      ") cr ON TRUE " +
                      "WHERE r.fiduciary_id = ? AND r.status = 'active' " +
                      "AND cr.timestamp BETWEEN ? AND ? " +
                      "ORDER BY r.id, cr.timestamp DESC";
                break;
            default:
                throw new Exception("Unknown Export Subtype: " + subtype);
        }
        File outFile = new File(EXPORT_DIR + jobId + ".csv");
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PrintWriter pw = null;
        ResultSetMetaData meta = null;
        end =  getNextDate(end); // to make sure that the current

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setTimestamp(2, new Timestamp(start.getTime()));
            pstmt.setTimestamp(3, new Timestamp(end.getTime()));

            rs = pstmt.executeQuery();
            pw = new PrintWriter(new FileWriter(outFile));

            meta = rs.getMetaData();
            int cols = meta.getColumnCount();

            // Write Header
            for (int i = 1; i <= cols; i++) {
                pw.print(meta.getColumnName(i) + (i < cols ? "," : ""));
            }
            pw.println();

            // Write Rows
            while (rs.next()) {
                for (int i = 1; i <= cols; i++) {
                    String val = org.tsicoop.dpdpcms.util.CsvSafe.cell(rs.getString(i)); // no spreadsheet formulas
                    pw.print((val == null ? "" : "\"" + val.replace("\"", "\"\"") + "\"") + (i < cols ? "," : ""));
                }
                pw.println();
            }
            // PrintWriter does not throw when a write fails, for example on a full disk.
            if (pw.checkError()) throw new java.io.IOException("The export file could not be written in full.");
        }catch(Exception e) {
            e.printStackTrace();
            if (pw != null) { pw.close(); pw = null; outFile.delete(); } // half a file must not pass for the export
            throw e; // the job is then marked FAILED
        }finally
        {
            pool.cleanup(rs,pstmt,conn);
            if(pw!=null)pw.close();
        }
        System.out.println(outFile.getAbsolutePath()+" created");
    }


    private void updateJobStatus(UUID jobId, String status, String info) {
        Connection conn = null;
        PoolDB pool = null;
        PreparedStatement pstmt = null;
        String sql = "UPDATE jobs SET status = ?, started_at = CASE WHEN ? = 'RUNNING' THEN NOW() ELSE started_at END, " +
                "completed_at = CASE WHEN ? IN ('COMPLETED', 'FAILED') THEN NOW() ELSE completed_at END, ";

        if ("FAILED".equals(status)) {
            sql += "error_message = ? WHERE id = ?";
        } else {
            sql += "output_file_path = ? WHERE id = ?";
        }

        try{
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, status);
            pstmt.setString(2, status);
            pstmt.setString(3, status);
            pstmt.setString(4, info);
            pstmt.setObject(5, jobId);
            pstmt.executeUpdate();
        } catch (Exception e) {
            e.printStackTrace();
        }finally{
            pool.cleanup(null,pstmt,conn);
        }

    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) {
        running = false;
        WebhookDispatcher.stopRetryWorker();
        new Audit().logEvents();
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
    }
}

package org.tsicoop.dpdpcms.util;

public class Constants {

    // --- Lifecycle Phases ---
    public static final String PHASE_COLLECTION = "COLLECTION";
    public static final String PHASE_PROCESSING = "PROCESSING";
    public static final String PHASE_MAINTENANCE = "MAINTENANCE";
    public static final String PHASE_ERASURE = "ERASURE";

    // --- Action Types (Triggered by Apps or Users) ---
    public static final String ACTION_CONSENT_GIVEN = "CONSENT_GIVEN";
    public static final String ACTION_LINK_USER = "LINK_USER";
    public static final String ACTION_PARENTAL_CONSENT = "PARENTAL_CONSENT";
    public static final String ACTION_CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN";
    public static final String ACTION_ERASURE_REQUEST = "ERASURE_REQUEST";
    public static final String ACTION_PERSONAL_CONTENT_ERASED = "PERSONAL_CONTENT_ERASED";
    public static final String ACTION_SECURITY_ALERT = "SECURITY_ALERT";

    public static final String ACTION_CONSENT_VALIDATION = "CONSENT_VALIDATION";
    public static final String ACTION_CORRECTION_REQUEST = "CORRECTION_REQUEST"; // Section 12 requirement
    public static final String ACTION_GRIEVANCE_SUBMITTED = "GRIEVANCE_SUBMITTED"; // Section 13 requirement

    // Consent Validation Status
    public static final String VALIDATION_SUCCESS = "VALIDATION_SUCCESS";
    public static final String VALIDATION_FAILED = "VALIDATION_FAILED";

    // --- Lifecycle Events (Triggered by CES / Internal System) ---
    public static final String EVENT_CESSATION = "CESSATION";
    public static final String EVENT_COLLECTION = "COLLECTION";
    public static final String EVENT_RETENTION_REACHED = "RETENTION_PERIOD_REACHED";
    public static final String EVENT_PURGE_INITIATED = "PURGE_INITIATED";
    public static final String EVENT_PURGE_IN_PROGRESS = "PURGE_IN_PROGRESS";
    public static final String EVENT_PURGE_COMPLETED = "PURGE_COMPLETED";
    public static final String EVENT_PURGE_FAILED = "PURGE_FAILED";
    public static final String EVENT_PURGE_CANCELLED = "PURGE_CANCELLED";
    public static final String EVENT_LEGAL_HOLD_APPLIED = "LEGAL_HOLD_APPLIED"; // Section 8(1) Exception

    // -- Purge Trigger Event

    public static final String PURGE_TRIGGER_ERASURE = "ErasureRequest";
    public static final String PURGE_TRIGGER_EXPIRY = "RetentionPolicyExpiry";

    // --- Notification Types ---
    public static final String NOTIF_EXPIRY_REMINDER = "EXPIRY_NOTIFICATION"; // Pre-expiry alert
    public static final String NOTIF_EARLIER_CONSENT = "EARLIER_CONSENT_NOTIFICATION"; // s.5(2), consent given before the Act
    public static final String NOTIF_PURGE_INIT = "PURGE_INIT_NOTIFICATION";
    public static final String NOTIF_PURGE_CONFIRM = "PURGE_CONFIRM_NOTIFICATION"; // Post-erasure proof
    public static final String NOTIF_LEGAL_ONHOLD = "PURGE_ONHOLD_NOTIFICATION";
    public static final String NOTIF_WITHDRAWAL_ACK = "WITHDRAWAL_ACKNOWLEDGMENT";
    public static final String NOTIF_CONSENT_GIVEN = "CONSENT_GIVEN_NOTIFICATION";
    public static final String NOTIF_ERASURE_REQUESTED = "ERASURE_REQUESTED_NOTIFICATION";
    public static final String NOTIF_BREACH = "BREACH_NOTIFICATION";
    public static final String NOTIF_GRIEVANCE_SUBMITTED = "GRIEVANCE_SUBMITTED_NOTIFICATION";
    public static final String NOTIF_GRIEVANCE_RESOLVED = "GRIEVANCE_RESOLVED_NOTIFICATION";
    public static final String NOTIF_GRIEVANCE_ESCALATED = "GRIEVANCE_ESCALATED_NOTIFICATION";
    public static final String NOTIF_GRIEVANCE_ASSIGNED = "GRIEVANCE_ASSIGNED_NOTIFICATION";
    public static final String NOTIF_RIGHTS_SUBMITTED = "RIGHTS_REQUEST_SUBMITTED_NOTIFICATION";
    public static final String NOTIF_RIGHTS_ASSIGNED = "RIGHTS_REQUEST_ASSIGNED_NOTIFICATION";
    public static final String NOTIF_RIGHTS_FULFILLED = "RIGHTS_REQUEST_FULFILLED_NOTIFICATION";
    public static final String NOTIF_RIGHTS_REJECTED = "RIGHTS_REQUEST_REJECTED_NOTIFICATION";
    public static final String NOTIF_PURPOSE_CLOSED = "PURPOSE_CLOSED_NOTIFICATION";
    public static final String NOTIF_PURGE_SLA = "PURGE_SLA_BREACH_NOTIFICATION";
    public static final String NOTIF_PURGE_OBLIGATION = "PURGE_PROCESSOR_OBLIGATION_NOTIFICATION";
    public static final String NOTIF_BREACH_BOARD = "BREACH_BOARD_DEADLINE_NOTIFICATION";

    // --- Age Categories (Section 9) ---
    public static final String AGE_ADULT = "ADULT";
    public static final String AGE_MINOR = "MINOR";

    //-- Service Type for Audit Logs
    public static final String SERVICE_TYPE_APP = "APP";
    public static final String SERVICE_TYPE_DPO_CONSOLE = "DPO_CONSOLE";
    public static final String SERVICE_TYPE_ADMIN_CONSOLE = "ADMIN_CONSOLE";
    public static final String SERVICE_TYPE_SYSTEM = "SYSTEM";
    /** The person themselves, signed in to the rights portal. */
    public static final String SERVICE_TYPE_PRINCIPAL = "PRINCIPAL_PORTAL";

    // Grievance Status
    public static final String GRIEVANCE_NEW = "NEW";
    public static final String GRIEVANCE_IN_PROGRESS = "IN_PROGRESS";
    public static final String GRIEVANCE_RESOLVED = "RESOLVED";
    public static final String GRIEVANCE_ESCALATED = "ESCALATED";

    // Server-side session cookie gating /console/admin/* and /console/dpo/* (see ConsoleAuthFilter).
    // Carries the same operator JWT issued at login, so the static console pages are no longer
    // reachable unauthenticated (CWE-602/CWE-306) while the existing Bearer-token API auth is untouched.
    public static final String CONSOLE_SESSION_COOKIE = "console_session";
}

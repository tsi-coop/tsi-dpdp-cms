package org.tsicoop.dpdpcms.util;

import java.util.List;

/**
 * The one list of every table column that holds a data principal's identity, and what is intended to happen to it when the
 * principal's data is erased. It is not an erasure routine: it is the inventory an erasure routine (and the planned principal-ID
 * encryption) must cover, and ErasureTargetsTest fails if a table gains a principal column that is not listed here.
 *
 * Dispositions describe the intended handling; ErasureScrub carries out the clearing. The decision (v0.7): principal IDs are
 * opaque, so the CMS keeps them on its evidence (consent, purges, grievances, requests, audit) as proof under DPDP s.6(10),
 * and does not pseudonymise them. Free text and files about the person are cleared, and nominees are deleted (ErasureScrub).
 */
public final class ErasureTargets {
    private ErasureTargets() {}

    public enum Disposition {
        /** Delete the row. */
        DELETE,
        /** Keep the row as evidence but replace the principal's identity with a one-way token. */
        PSEUDONYMISE,
        /** Keep (evidence of the erasure itself); identity is already a pseudonym or must stay linkable for the Board. */
        RETAIN_EVIDENCE,
        /** Append-only ledger: cannot be changed, so the identity must be stored pseudonymised from the start. */
        IMMUTABLE_PSEUDONYM_AT_WRITE
    }

    public static final class Target {
        public final String table, column;
        public final Disposition disposition;
        public final String note;
        Target(String table, String column, Disposition d, String note) { this.table = table; this.column = column; this.disposition = d; this.note = note; }
        public String key() { return table + "." + column; }
    }

    private static Target t(String table, String column, Disposition d, String note) { return new Target(table, column, d, note); }

    public static final List<Target> ALL = List.of(
        t("consent_records", "user_id", Disposition.RETAIN_EVIDENCE, "consent evidence (s.6(10)); the opaque ID stays"),
        t("data_principal", "user_id", Disposition.DELETE, "the CES work list entry"),
        t("data_principal", "transferred_to_user_id", Disposition.RETAIN_EVIDENCE, "on a visitor: the user its choices were copied to"),
        t("data_principal", "guardian_id", Disposition.DELETE, "the guardian's identity"),
        t("audit_outbox", "user_id", Disposition.RETAIN_EVIDENCE, "an audit entry waiting a few minutes to join the audit log"),
            t("consent_validations", "user_id", Disposition.DELETE, "which app checked consent for whom"),
        t("purge_requests", "user_id", Disposition.RETAIN_EVIDENCE, "evidence that the erasure was carried out"),
        t("notifications", "recipient_id", Disposition.DELETE, "in-app notices addressed to the principal (recipient_type PRINCIPAL)"),
        t("grievances", "user_id", Disposition.RETAIN_EVIDENCE, "the complaint record; subject, description, feedback comment and attachments are cleared once closed"),
        t("rights_requests", "user_id", Disposition.RETAIN_EVIDENCE, "access and correction requests; the description is cleared once closed"),
        t("nominations", "user_id", Disposition.DELETE, "the principal's nominee (the nominee's own details are deleted with it)"),
        t("retention_reviews", "user_id", Disposition.DELETE, "overdue purposes waiting for the DPO; the purge request is the evidence"),
        t("widget_requests", "user_id", Disposition.DELETE, "results of recent widget saves; short-lived"),
        t("legal_holds", "user_id", Disposition.RETAIN_EVIDENCE, "a hold exists because the data must be kept: ends first, then erasure proceeds"),
        t("parental_verification_logs", "child_principal_id", Disposition.RETAIN_EVIDENCE, "guardian verification evidence; proof_metadata is cleared"),
        t("parental_verification_logs", "guardian_principal_id", Disposition.RETAIN_EVIDENCE, "guardian verification evidence; proof_metadata is cleared"),
        t("breach_affected_principals", "user_id", Disposition.RETAIN_EVIDENCE, "who a breach affected; the Board record keeps the count"),
        t("evidence_certificates", "subject_principal_id", Disposition.RETAIN_EVIDENCE, "signed evidence issued to a court or the Board"),
        t("audit_logs", "user_id", Disposition.IMMUTABLE_PSEUDONYM_AT_WRITE, "append-only and hash-chained: cannot be edited afterwards")
    );

    public static boolean isRegistered(String table, String column) {
        for (Target x : ALL) if (x.table.equals(table) && x.column.equals(column)) return true;
        return false;
    }
}

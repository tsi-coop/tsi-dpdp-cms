package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.framework.SystemConfig;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The guardian audit lists a "yes" with no guardian reference, not a withdrawal or erasure the person made. Needs db/01..48. */
class MinorConsentAuditDbTest {
    private static UUID fid;
    private static String pol;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = UUID.randomUUID();
        sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", fid, "f" + fid.toString().substring(0, 8), fid.toString().substring(0, 8) + ".test");
        pol = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW(), 'ACTIVE', 'IN', '{\"en\":{}}'::jsonb, NOW(), NOW())", pol, fid);
    }

    private static void sql(String q, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); }
    }

    private static final String NEW_YES = "[{\"data_point_id\":\"p1\",\"consent_granted\":true}]";
    private static final String WITHDREW_P2 = "[{\"data_point_id\":\"p1\",\"consent_granted\":true,\"carried_from_record_id\":\"r0\"},{\"data_point_id\":\"p2\",\"consent_granted\":false}]";
    private static final String ALL_NO = "[{\"data_point_id\":\"p1\",\"consent_granted\":false}]";

    private static void record(String user, String mechanism, String choices, int secondsAgo) throws Exception {
        sql("INSERT INTO consent_records (id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents, is_active_consent) " +
                "VALUES (uuid_generate_v4(), ?, ?, ?, '1', NOW() - (? * interval '1 second'), 'IN', 'en', ?, ?, 'x', ?::jsonb, ?)",
                user, fid, pol, secondsAgo, mechanism, mechanism, choices, secondsAgo == 0);
    }

    /** What the audit lists for one person, as "MECHANISM FINDING". */
    private static List<String> listed(String user) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null;
        try {
            ps = c.prepareStatement("SELECT cr.consent_mechanism || ' ' || t.finding FROM (" + MinorConsentAudit.ROWS_SQL + ") t JOIN consent_records cr ON cr.id = t.consent_id WHERE t.principal = ? ORDER BY t.consent_timestamp");
            ps.setObject(1, fid); ps.setString(2, user);
            rs = ps.executeQuery();
            List<String> out = new ArrayList<>();
            while (rs.next()) out.add(rs.getString(1));
            return out;
        } finally { pool.cleanup(rs, ps, c); }
    }

    @Test
    void aChildsOwnWithdrawalOrErasureIsNotListedButAYesWithoutAReferenceIs() throws Exception {
        String kid = "mc-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO data_principal (user_id, fiduciary_id, age_category, verification_status) VALUES (?, ?, 'MINOR', 'VERIFIED')", kid, fid);
        record(kid, "CONSENT_GIVEN", NEW_YES, 40);
        record(kid, "CONSENT_GIVEN", WITHDREW_P2, 20);   // a purpose withdrawn: the earlier yes is only carried forward
        record(kid, "ERASURE_REQUEST", ALL_NO, 0);
        assertEquals(List.of("CONSENT_GIVEN MISSING_LOG"), listed(kid));
    }

    @Test
    void aPersonWithALawfulGuardianIsTreatedTheSame() throws Exception {
        String ward = "mw-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO data_principal (user_id, fiduciary_id, guardianship_status) VALUES (?, ?, 'VERIFIED')", ward, fid);
        record(ward, "CONSENT_GIVEN", WITHDREW_P2, 0);
        assertEquals(List.of(), listed(ward));
    }
}

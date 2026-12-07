package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.*;

/** The persona list in the database, and the persona checks made when a policy is submitted or goes live. */
public final class PersonaStore {
    private PersonaStore() {}

    /** One policy version that is not archived, with the personas it names. */
    private static final class Version {
        final String policyId, version, status;
        final Set<String> personas;
        Version(String policyId, String version, String status, Set<String> personas) {
            this.policyId = policyId; this.version = version; this.status = status; this.personas = personas;
        }
    }

    /** Why a version may not go forward, or null. {@code overlap} tells a conflict from an invalid value. */
    public static final class Refusal {
        public final String message;
        public final boolean overlap;
        Refusal(String message, boolean overlap) { this.message = message; this.overlap = overlap; }
    }

    /** The valid personas of a fiduciary. A fiduciary with no list yet (created after the upgrade) gets the defaults. */
    public static Set<String> listed(Connection conn, UUID fiduciaryId) throws SQLException {
        Set<String> out = read(conn, fiduciaryId);
        if (out.isEmpty()) {
            for (String persona : PersonaRules.DEFAULTS) insert(conn, fiduciaryId, persona, "default");
            out = read(conn, fiduciaryId);
        }
        if (!out.containsAll(PersonaRules.BUILT_IN)) {
            for (String persona : PersonaRules.BUILT_IN) insert(conn, fiduciaryId, persona, "default");
            out = read(conn, fiduciaryId);
        }
        return out;
    }

    private static Set<String> read(Connection conn, UUID fiduciaryId) throws SQLException {
        Set<String> out = new TreeSet<>();
        try (PreparedStatement ps = conn.prepareStatement("SELECT persona_id FROM personas WHERE fiduciary_id = ?")) {
            ps.setObject(1, fiduciaryId);
            try (ResultSet rs = ps.executeQuery()) { while (rs.next()) out.add(rs.getString(1)); }
        }
        return out;
    }

    private static boolean insert(Connection conn, UUID fiduciaryId, String persona, String addedBy) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "INSERT INTO personas (fiduciary_id, persona_id, added_by) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")) {
            ps.setObject(1, fiduciaryId);
            ps.setString(2, persona);
            ps.setString(3, addedBy);
            return ps.executeUpdate() > 0;
        }
    }

    private static List<Version> openVersions(Connection conn, UUID fiduciaryId) throws SQLException {
        List<Version> out = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT id, version, status, policy_content::text FROM consent_policies WHERE fiduciary_id = ? AND status <> 'ARCHIVED' ORDER BY id, version")) {
            ps.setObject(1, fiduciaryId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    JSONObject content;
                    try { content = (JSONObject) new JSONParser().parse(rs.getString(4)); }
                    catch (Exception e) { throw new SQLException("Unreadable policy content: " + rs.getString(1), e); }
                    out.add(new Version(rs.getString(1), rs.getString(2), rs.getString(3), PersonaRules.personasOf(content)));
                }
            }
        }
        return out;
    }

    /** The list as the console shows it: who uses each persona, existing overlaps and look-alike names. */
    @SuppressWarnings("unchecked")
    public static JSONArray describe(UUID fiduciaryId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            Set<String> listed = listed(conn, fiduciaryId);
            List<Version> versions = openVersions(conn, fiduciaryId);
            Map<String, List<String>> alike = PersonaRules.lookAlikes(listed);
            JSONArray out = new JSONArray();
            for (String persona : listed) {
                JSONArray usedBy = new JSONArray();
                Set<String> activePolicies = new HashSet<>();
                for (Version v : versions) {
                    if (!v.personas.contains(persona)) continue;
                    JSONObject use = new JSONObject();
                    use.put("policy_id", v.policyId);
                    use.put("version", v.version);
                    use.put("status", v.status);
                    usedBy.add(use);
                    if ("ACTIVE".equals(v.status)) activePolicies.add(v.policyId);
                }
                JSONObject entry = new JSONObject();
                entry.put("persona_id", persona);
                entry.put("built_in", PersonaRules.BUILT_IN.contains(persona));
                entry.put("used_by", usedBy);
                entry.put("overlap", activePolicies.size() > 1);
                JSONArray similar = new JSONArray();
                similar.addAll(alike.getOrDefault(persona, List.of()));
                entry.put("similar_to", similar);
                out.add(entry);
            }
            return out;
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** @return false if the persona was already listed */
    public static boolean add(UUID fiduciaryId, String persona, String addedBy) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            listed(conn, fiduciaryId); // so that a first addition does not replace the defaults
            return insert(conn, fiduciaryId, persona, addedBy);
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** The policies (not archived) that name this persona, as "id version". */
    public static List<String> usedBy(UUID fiduciaryId, String persona) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            List<String> out = new ArrayList<>();
            for (Version v : openVersions(conn, fiduciaryId)) if (v.personas.contains(persona)) out.add(v.policyId + " " + v.version);
            return out;
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** @return false if the persona was not listed */
    public static boolean remove(UUID fiduciaryId, String persona) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM personas WHERE fiduciary_id = ? AND persona_id = ?")) {
                ps.setObject(1, fiduciaryId);
                ps.setString(2, persona);
                return ps.executeUpdate() > 0;
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** What to tell the author of a draft: unlisted values, or none at all. Empty when there is nothing to say. */
    public static List<String> draftWarnings(UUID fiduciaryId, JSONObject policyContent) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            Refusal r = invalid(PersonaRules.personasOf(policyContent), listed(conn, fiduciaryId));
            return r == null ? List.of() : List.of(r.message);
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    private static Refusal invalid(Set<String> personas, Set<String> listed) {
        String valid = " Valid personas: " + String.join(", ", listed) + ".";
        if (personas.isEmpty()) {
            return new Refusal("The policy names no persona in 'data_subject_categories'." + valid, false);
        }
        if (PersonaRules.mixesVisitors(personas)) {
            return new Refusal("A visitor persona (" + String.join(", ", PersonaRules.BUILT_IN) + ") takes a policy of its own; this policy names "
                    + String.join(", ", personas) + ".", false);
        }
        List<String> unlisted = PersonaRules.unlisted(personas, listed);
        if (unlisted.isEmpty()) return null;
        return new Refusal("Persona(s) not on the persona list: " + String.join(", ", unlisted) + "." + valid
                + " The DPO can add a persona under Settings.", false);
    }

    /** The checks made when a version is submitted: listed personas, and no new overlap with a live or submitted policy. */
    public static Refusal checkSubmission(UUID fiduciaryId, String policyId, String version) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            List<Version> versions = openVersions(conn, fiduciaryId);
            Set<String> candidate = personasOfVersion(versions, policyId, version);
            Refusal r = invalid(candidate, listed(conn, fiduciaryId));
            return r != null ? r : overlap(versions, policyId, candidate, Set.of("ACTIVE", "UNDER_REVIEW"));
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /**
     * The overlap check made again as a version goes live, on the caller's transaction. Takes a per-fiduciary lock held
     * until that transaction ends, so two policies cannot go live for the same persona at once.
     */
    public static Refusal checkActivation(Connection conn, UUID fiduciaryId, String policyId, String version) throws SQLException {
        try (PreparedStatement lock = conn.prepareStatement("SELECT pg_advisory_xact_lock(hashtext(?))")) {
            lock.setString(1, "persona:" + fiduciaryId);
            lock.execute();
        }
        List<Version> versions = openVersions(conn, fiduciaryId);
        return overlap(versions, policyId, personasOfVersion(versions, policyId, version), Set.of("ACTIVE"));
    }

    private static Set<String> personasOfVersion(List<Version> versions, String policyId, String version) {
        for (Version v : versions) if (v.policyId.equals(policyId) && v.version.equals(version)) return v.personas;
        return Set.of();
    }

    private static Refusal overlap(List<Version> versions, String policyId, Set<String> candidate, Set<String> against) {
        Set<String> live = new HashSet<>();
        Map<String, Set<String>> others = new HashMap<>();
        for (Version v : versions) {
            if (v.policyId.equals(policyId)) {
                if ("ACTIVE".equals(v.status)) live.addAll(v.personas);
            } else if (against.contains(v.status)) {
                others.computeIfAbsent(v.policyId, k -> new HashSet<>()).addAll(v.personas);
            }
        }
        Map<String, String> clashes = PersonaRules.newOverlaps(candidate, live, others);
        if (clashes.isEmpty()) return null;
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, String> c : clashes.entrySet()) parts.add("persona '" + c.getKey() + "' already belongs to policy '" + c.getValue() + "'");
        return new Refusal("Publication Conflict: " + String.join("; ", parts)
                + ". A persona may belong to only one active policy. Add these purposes to that policy, or archive it first.", true);
    }
}

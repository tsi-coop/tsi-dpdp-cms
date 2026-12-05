package org.tsicoop.dpdpcms.framework;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** The widget's visitor token, and the eviction that lets the rate limiter face a public endpoint. */
class WidgetFrameworkTest {

    @BeforeEach
    void freshStore() { OperatorSessions.useStore(new OperatorSessions.MemoryStore()); }

    @Test
    void aVisitorTokenNamesItsVisitorForItsOwnAppOnly() {
        UUID app = UUID.randomUUID();
        String token = JWTUtil.generateVisitorToken("anon_abc", app);
        assertEquals("anon_abc", JWTUtil.getVisitorSubject(token, app));
        assertNull(JWTUtil.getVisitorSubject(token, UUID.randomUUID()));
    }

    @Test
    void aVisitorTokenIsNoKindOfSession() {
        String token = JWTUtil.generateVisitorToken("anon_abc", UUID.randomUUID());
        assertFalse(JWTUtil.isTokenValid(token));          // nor after a restart: any "typ" but OPERATOR is refused
        assertNull(JWTUtil.getPrincipalClaims(token));
        assertNull(JWTUtil.getSyncClaimsFromToken(token));
        assertNull(JWTUtil.getMfaEnrolClaims(token));
        assertNull(JWTUtil.getMfaChallengeSubject(token));
    }

    @Test
    void otherTokensAreNotVisitorTokens() {
        UUID app = UUID.randomUUID();
        assertNull(JWTUtil.getVisitorSubject(JWTUtil.generateToken("a@example.test", "a", "ADMIN", true), app));
        assertNull(JWTUtil.getVisitorSubject(JWTUtil.generatePrincipalToken("anon_abc", app.toString()), app));
        assertNull(JWTUtil.getVisitorSubject(JWTUtil.generateSyncToken("anon_abc", app.toString()), app));
    }

    @Test
    void aTamperedOrExpiredVisitorTokenIsRefused() throws Exception {
        UUID app = UUID.randomUUID();
        String[] part = JWTUtil.generateVisitorToken("anon_abc", app).split("\\.");
        String[] other = JWTUtil.generateVisitorToken("anon_xyz", app).split("\\.");
        assertNull(JWTUtil.getVisitorSubject(part[0] + "." + other[1] + "." + part[2], app));
        assertNull(JWTUtil.getVisitorSubject("not-a-token", app));
        Method create = JWTUtil.class.getDeclaredMethod("createTokenObj", Map.class, String.class, long.class);
        create.setAccessible(true);
        Map<String, Object> claims = new HashMap<>();
        claims.put("typ", "WIDGET_VISITOR");
        claims.put("app", app.toString());
        assertNull(JWTUtil.getVisitorSubject((String) create.invoke(null, claims, "anon_abc", -5000L), app));
    }

    @Test
    void aUserTokenNamesItsUserForItsOwnAppOnlyAndIsNoKindOfSession() {
        UUID app = UUID.randomUUID();
        String token = JWTUtil.generateWidgetUserToken("u-1", app);
        assertEquals("u-1", JWTUtil.getWidgetUserSubject(token, app));
        assertNull(JWTUtil.getWidgetUserSubject(token, UUID.randomUUID()));
        assertNull(JWTUtil.getVisitorSubject(token, app));
        assertNull(JWTUtil.getWidgetUserSubject(JWTUtil.generateVisitorToken("u-1", app), app));
        assertFalse(JWTUtil.isTokenValid(token));          // nor after a restart: any "typ" but OPERATOR is refused
        assertNull(JWTUtil.getPrincipalClaims(token));
        assertNull(JWTUtil.getSyncClaimsFromToken(token));
        assertNull(JWTUtil.getMfaEnrolClaims(token));
        assertNull(JWTUtil.getMfaChallengeSubject(token));
        long life = JWTUtil.getExpiryFromToken(token).getTime() - System.currentTimeMillis();
        assertTrue(life > 29 * 60_000L && life <= 30 * 60_000L, "30 minutes: " + life);
    }

    @Test
    void theLimiterForgetsBucketsWhoseWindowHasPassed() {
        String shortLived = "sweep-short-" + UUID.randomUUID(), longLived = "sweep-long-" + UUID.randomUUID();
        assertTrue(LoginRateLimiter.isAllowed(longLived, 1, 3_600_000L));
        int before = LoginRateLimiter.size();
        assertTrue(LoginRateLimiter.isAllowed(shortLived, 1, 1000L));
        assertEquals(before + 1, LoginRateLimiter.size());
        LoginRateLimiter.sweep(System.currentTimeMillis() + 2000L);
        assertTrue(LoginRateLimiter.size() <= before);
        assertFalse(LoginRateLimiter.isAllowed(longLived, 1, 3_600_000L), "a bucket still in its window keeps counting");
    }
}

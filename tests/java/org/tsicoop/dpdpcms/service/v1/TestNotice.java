package org.tsicoop.dpdpcms.service.v1;

/** The withdrawal route and Board statement a policy needs before it is sent for review (NoticeRoutes), for test fixtures. */
final class TestNotice {
    private TestNotice() {}

    /** JSON members, with a trailing comma, to put first in a language block. */
    static final String ROUTES = "\"withdrawal_info\":\"Withdraw under Settings.\",\"board_complaint_info\":\"You may complain to the Board.\"," +
            "\"links\":{\"withdraw_consent_url\":\"https://example.test/consents\"},";
}

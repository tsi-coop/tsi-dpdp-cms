package org.tsicoop.dpdpcms.service.v1;

/** The withdrawal route, Board statement and DPO contact a policy needs before it is sent for review (NoticeRoutes), for test fixtures. */
final class TestNotice {
    private TestNotice() {}

    /** The DPO contact the fixtures carry, which replies to rights requests and grievances must give back. */
    static final String CONTACT = "DPO: dpo@example.test, +91 80 0000 0000";

    /** JSON members, with a trailing comma, to put first in a language block. */
    static final String ROUTES = "\"withdrawal_info\":\"Withdraw under Settings.\",\"board_complaint_info\":\"You may complain to the Board.\"," +
            "\"grievance_redressal_info\":\"" + CONTACT + "\"," +
            "\"links\":{\"withdraw_consent_url\":\"https://example.test/consents\"},";
}

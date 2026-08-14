package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.not;

/**
 * Topic 08 — A09. At tag 08-fixed the same two actions leave a trail an
 * administrator can read: a successful transfer and a denied account read, both
 * attributed to alice. The trail records what happened, never the credential that
 * authorised it.
 */
class AuditTrailTest {

    private static final String TRANSFER_BODY =
            "{\"fromAccountId\":1001,\"toAccountId\":2002,"
            + "\"amount\":1.00,\"description\":\"audit probe\"}";

    @Test
    void transferAndDenialAreAudited() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(TRANSFER_BODY)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);

        String adminToken = TokenClient.tokenFor("admin");

        // Matched by content, not by position: other tests in the suite also leave
        // events, so the trail is shared and its ordering is not this test's to own.
        String trail = RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + adminToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(200)
                .body("findAll { it.actor == 'alice' && it.action == 'TRANSFER' "
                        + "&& it.outcome == 'SUCCESS' }", not(empty()))
                .body("findAll { it.actor == 'alice' && it.action == 'ACCOUNT_READ' "
                        + "&& it.outcome == 'DENIED' }", not(empty()))
                .extract()
                .asString();

        assertThat(trail, not(containsString("Bearer")));
        assertThat(trail, not(containsString("eyJ")));   // no JWT, in any field
    }

    @Test
    void auditTrailIsAdminOnly() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(403);
    }
}

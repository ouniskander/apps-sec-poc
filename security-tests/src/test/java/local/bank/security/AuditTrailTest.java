package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.empty;

/**
 * Topic 08 — A09. At tag 08-vuln the bank records nothing security-relevant: alice
 * moves money and probes an account she does not own, and the trail an administrator
 * reads is empty. Task 2 wires the audit calls so the same two actions leave a
 * record.
 */
class AuditTrailTest {

    private static final String TRANSFER_BODY =
            "{\"fromAccountId\":1001,\"toAccountId\":2002,"
            + "\"amount\":1.00,\"description\":\"audit probe\"}";

    @Test
    void transferLeavesNoAuditTrail() {
        String aliceToken = TokenClient.tokenFor("alice");

        // Alice moves EUR 1 of her own money — legitimate, and auditable.
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(TRANSFER_BODY)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);

        // ...and probes an account she does not own — refused, and worth recording.
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);

        String adminToken = TokenClient.tokenFor("admin");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + adminToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(200)
                .body("$", empty());   // FLAW: the bank cannot say who did either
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
                .statusCode(403);   // a trail every customer can read is its own flaw
    }
}

package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 02 — A01 Broken Access Control (IDOR).
 * At tag 02-vuln these tests assert the attack SUCCEEDS, proving the flaw is real.
 * Task 12 flips them to assert the attack is blocked (403).
 */
class BrokenAccessControlTest {

    @Test
    void aliceCannotReadBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);   // attack blocked
    }

    @Test
    void aliceCannotDebitBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");
        String theft = "{\"fromAccountId\":2002,\"toAccountId\":1001,"
                + "\"amount\":500.00,\"description\":\"theft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(theft)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(403);   // attack blocked
    }

    @Test
    void aliceCanStillReadHerOwnAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/1001")
                .then()
                .statusCode(200)
                .body("ownerUsername", equalTo("alice"));
    }
}

package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 05 — A04. At tag 05-vuln an over-balance transfer was accepted; at
 * 05-fixed the sufficient-funds check rejects it with 422.
 */
class OverdraftTest {

    @Test
    void overdraftIsRejected() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":999999.00,\"description\":\"overdraft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(422);   // rejected
    }
}

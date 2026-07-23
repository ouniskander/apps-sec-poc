package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 05 — A04. At tag 05-vuln a negative transfer amount is accepted (204),
 * reversing the money flow. Task 2 flips this to expect 400.
 */
class NegativeAmountTest {

    @Test
    void negativeAmountIsAccepted() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":-500.00,\"description\":\"negative\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);   // FLAW: negative amount accepted
    }
}

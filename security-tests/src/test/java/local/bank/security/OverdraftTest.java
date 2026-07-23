package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 05 — A04. At tag 05-vuln a transfer exceeding the balance is accepted
 * (204), overdrawing the account. Task 2 flips this to expect 422.
 */
class OverdraftTest {

    @Test
    void overdraftIsAccepted() {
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
                .statusCode(204);   // FLAW: overdraft accepted
    }
}

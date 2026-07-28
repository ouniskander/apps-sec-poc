package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.nullValue;

/**
 * Topic 06 — A05. At tag 06-fixed error responses are generic — no Java stack
 * trace is leaked to the client.
 */
class VerboseErrorTest {

    @Test
    void errorResponseHidesStackTrace() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"fromAccountId\":\"abc\",\"toAccountId\":2002,\"amount\":10}")
                .when()
                .post("/api/transfers")
                .then()
                .body("trace", nullValue());   // no stack trace leaked
    }
}

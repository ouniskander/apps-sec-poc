package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.notNullValue;

/**
 * Topic 06 — A05. At tag 06-vuln an error response leaks a Java stack trace to
 * the client. Task 2 sanitizes it.
 */
class VerboseErrorTest {

    @Test
    void errorResponseLeaksStackTrace() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"fromAccountId\":\"abc\",\"toAccountId\":2002,\"amount\":10}")
                .when()
                .post("/api/transfers")
                .then()
                .body("trace", notNullValue());   // FLAW: stack trace leaked
    }
}

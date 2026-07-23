package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 03 — A07. At tag 03-vuln the backend accepts an unsigned forged token,
 * so this asserts the attack SUCCEEDS. Task 3 flips it to expect 401.
 */
class JwtForgeryTest {

    @Test
    void forgedTokenImpersonatesBob() {
        String forged = ForgedTokenClient.forge("bob");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + forged)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(200)                         // FLAW: forgery accepted
                .body("ownerUsername", equalTo("bob"));
    }
}

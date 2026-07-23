package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 03 — A07. At tag 03-vuln the backend accepted an unsigned forged token;
 * at 03-fixed the signature is verified, so the forgery is rejected with 401.
 */
class JwtForgeryTest {

    @Test
    void forgedTokenIsRejected() {
        String forged = ForgedTokenClient.forge("bob");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + forged)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(401);   // forgery blocked
    }
}

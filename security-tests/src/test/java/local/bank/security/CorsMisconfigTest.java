package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 06 — A05. At tag 06-vuln the backend allows any cross-origin caller,
 * echoing an arbitrary Origin in Access-Control-Allow-Origin. Task 2 restricts it.
 */
class CorsMisconfigTest {

    @Test
    void anyOriginIsAllowed() {
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Origin", "http://evil.example")
                .when()
                .get("/api/me")
                .then()
                .header("Access-Control-Allow-Origin", equalTo("http://evil.example"));
    }
}

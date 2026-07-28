package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 06 — A05. At tag 06-fixed CORS is restricted to the real frontend origin,
 * so a foreign origin is not echoed in Access-Control-Allow-Origin.
 */
class CorsMisconfigTest {

    @Test
    void foreignOriginIsNotAllowed() {
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Origin", "http://evil.example")
                .when()
                .get("/api/me")
                .then()
                .header("Access-Control-Allow-Origin", not(equalTo("http://evil.example")));
    }
}

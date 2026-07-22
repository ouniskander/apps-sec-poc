package local.bank.security;

import io.restassured.RestAssured;

/** Fetches a password-grant access token for a lab user from Keycloak. */
public final class TokenClient {

    static final String KEYCLOAK_BASE_URL =
            System.getenv().getOrDefault("KEYCLOAK_BASE_URL", "http://localhost:8080");
    static final String BANK_BASE_URL =
            System.getenv().getOrDefault("BANK_BASE_URL", "http://localhost:8081");

    private TokenClient() {
    }

    public static String tokenFor(String username) {
        return RestAssured.given()
                .baseUri(KEYCLOAK_BASE_URL)
                .contentType("application/x-www-form-urlencoded")
                .formParam("client_id", "bank-frontend")
                .formParam("grant_type", "password")
                .formParam("username", username)
                .formParam("password", "password")
                .when()
                .post("/realms/bank/protocol/openid-connect/token")
                .then()
                .statusCode(200)
                .extract()
                .path("access_token");
    }
}

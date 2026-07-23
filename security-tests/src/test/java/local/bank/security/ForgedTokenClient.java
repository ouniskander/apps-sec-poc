package local.bank.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Builds an unsigned (alg:none) JWT with an attacker-chosen identity. */
public final class ForgedTokenClient {

    private ForgedTokenClient() {
    }

    public static String forge(String username) {
        String header = base64Url("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        String payload = base64Url("{\"preferred_username\":\"" + username + "\"}");
        return header + "." + payload + ".";
    }

    private static String base64Url(String json) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}

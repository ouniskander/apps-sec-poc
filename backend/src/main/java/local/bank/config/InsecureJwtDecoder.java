package local.bank.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

/**
 * TOPIC 03 (A07 Identification and Authentication Failures): DELIBERATELY INSECURE.
 * Decodes the JWT payload and trusts every claim without verifying the signature,
 * issuer, or expiry. Any forged token — including alg:none — is accepted. The
 * topic 03 fix deletes this class and restores real validation.
 */
public class InsecureJwtDecoder implements JwtDecoder {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Override
    @SuppressWarnings("unchecked")
    public Jwt decode(String token) throws JwtException {
        try {
            String[] parts = token.split("\\.");
            String headerJson = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            Map<String, Object> headers = MAPPER.readValue(headerJson, Map.class);
            Map<String, Object> claims = MAPPER.readValue(payloadJson, Map.class);

            Instant issued = Instant.now();
            Instant expires = issued.plusSeconds(3600);
            return Jwt.withTokenValue(token)
                    .headers(h -> h.putAll(headers))
                    .claims(c -> c.putAll(claims))
                    .issuedAt(issued)
                    .expiresAt(expires)
                    .build();
        } catch (Exception e) {
            throw new JwtException("Could not decode token", e);
        }
    }
}

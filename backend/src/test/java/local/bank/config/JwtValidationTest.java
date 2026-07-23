package local.bank.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class JwtValidationTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void rejectsAnUnsignedForgedToken() throws Exception {
        // header {"alg":"none","typ":"JWT"} . payload {"preferred_username":"bob"} .
        String forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"
                + ".eyJwcmVmZXJyZWRfdXNlcm5hbWUiOiJib2IifQ.";

        mockMvc.perform(get("/api/accounts/2002")
                        .header("Authorization", "Bearer " + forged))
                .andExpect(status().isUnauthorized());
    }
}

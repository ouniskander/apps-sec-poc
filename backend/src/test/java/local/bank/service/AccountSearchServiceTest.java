package local.bank.service;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
class AccountSearchServiceTest {

    @Autowired
    AccountSearchService searchService;

    @Test
    void plainSearchReturnsOnlyTheCallersAccounts() {
        List<Map<String, Object>> results = searchService.search("alice", "FR76");
        assertThat(results).allSatisfy(row -> assertThat(row.get("owner")).isEqualTo("alice"));
    }

    // TOPIC 04: documents the SQL-injection flaw. Topic 04 fix replaces this test.
    @Test
    void injectionBreaksOutOfTheUsernameFilter() {
        List<Map<String, Object>> results =
                searchService.search("alice", "%' OR '1'='1' OR a.iban LIKE '%");
        assertThat(results).anySatisfy(row -> assertThat(row.get("owner")).isEqualTo("bob"));
    }
}

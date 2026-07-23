package local.bank.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

@Service
public class AccountSearchService {

    private final JdbcTemplate jdbc;

    public AccountSearchService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * TOPIC 04 FIX (A03): parameterized query. The fragment is bound as a value, so
     * an injection string is treated as a literal IBAN fragment.
     */
    public List<Map<String, Object>> search(String username, String ibanFragment) {
        String sql = "SELECT a.id AS id, a.iban AS iban, a.balance AS balance, c.username AS owner "
                + "FROM account a JOIN customer c ON c.id = a.owner_id "
                + "WHERE c.username = ? AND a.iban LIKE ?";
        return jdbc.queryForList(sql, username, "%" + ibanFragment + "%");
    }
}

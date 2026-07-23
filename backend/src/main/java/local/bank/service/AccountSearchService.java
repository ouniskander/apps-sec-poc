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
     * TOPIC 04 (A03 Injection): DELIBERATELY VULNERABLE. Builds SQL by string
     * concatenation, so an attacker can break out of the username filter and read
     * every account. The topic 04 fix parameterizes this query.
     */
    public List<Map<String, Object>> search(String username, String ibanFragment) {
        String sql = "SELECT a.id AS id, a.iban AS iban, a.balance AS balance, c.username AS owner "
                + "FROM account a JOIN customer c ON c.id = a.owner_id "
                + "WHERE c.username = '" + username + "' AND a.iban LIKE '%" + ibanFragment + "%'";
        return jdbc.queryForList(sql);
    }
}

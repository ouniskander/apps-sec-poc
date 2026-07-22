package local.bank.service;

import local.bank.domain.Account;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;

import org.springframework.web.server.ResponseStatusException;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@ActiveProfiles("test")
class AccountServiceTest {

    @Autowired
    AccountService accountService;

    @Test
    void listsOnlyTheAccountsOwnedByTheCaller() {
        List<Account> aliceAccounts = accountService.findOwnedBy("alice");

        assertThat(aliceAccounts).hasSize(1);
        assertThat(aliceAccounts.get(0).getId()).isEqualTo(1001L);
    }

    @Test
    void findByIdReturnsTheCallersOwnAccount() {
        Account own = accountService.findById(1001L, "alice");
        assertThat(own.getOwner().getUsername()).isEqualTo("alice");
    }

    @Test
    void findByIdRejectsAccessToSomeoneElsesAccount() {
        assertThatThrownBy(() -> accountService.findById(2002L, "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(403);
    }
}

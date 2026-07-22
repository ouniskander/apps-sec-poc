package local.bank.service;

import local.bank.domain.Account;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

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

    // TOPIC 01: documents the planted flaw. Topic 02 replaces this test.
    @Test
    void findByIdReturnsAnyAccountRegardlessOfOwner() {
        Account bobsAccount = accountService.findById(2002L, "alice");

        assertThat(bobsAccount.getOwner().getUsername()).isEqualTo("bob");
    }
}

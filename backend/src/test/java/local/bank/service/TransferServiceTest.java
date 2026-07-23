package local.bank.service;

import local.bank.domain.Account;
import local.bank.repository.AccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;

import java.math.BigDecimal;

import org.springframework.web.server.ResponseStatusException;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class TransferServiceTest {

    @Autowired
    TransferService transferService;

    @Autowired
    AccountRepository accountRepository;

    @Test
    void movesMoneyBetweenAccounts() {
        transferService.transfer(1001L, 2002L, new BigDecimal("50.00"), "rent", "alice");

        Account alice = accountRepository.findById(1001L).orElseThrow();
        Account bob = accountRepository.findById(2002L).orElseThrow();

        assertThat(alice.getBalance()).isEqualByComparingTo("4950.00");
        assertThat(bob.getBalance()).isEqualByComparingTo("3050.00");
    }

    @Test
    void rejectsTransferFromAnAccountTheCallerDoesNotOwn() {
        assertThatThrownBy(() ->
                transferService.transfer(2002L, 1001L, new BigDecimal("100.00"), "theft", "alice"))
                .isInstanceOf(ResponseStatusException.class);

        Account bob = accountRepository.findById(2002L).orElseThrow();
        assertThat(bob.getBalance()).isEqualByComparingTo("3000.00"); // unchanged
    }

    @Test
    void rejectsNegativeAmount() {
        assertThatThrownBy(() ->
                transferService.transfer(1001L, 2002L, new BigDecimal("-500.00"), "x", "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(400);
    }

    @Test
    void rejectsOverdraft() {
        assertThatThrownBy(() ->
                transferService.transfer(1001L, 2002L, new BigDecimal("999999.00"), "x", "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(422);
    }
}

package local.bank.service;

import local.bank.domain.Account;
import local.bank.domain.BankTransaction;
import local.bank.repository.AccountRepository;
import local.bank.repository.BankTransactionRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.time.Instant;

@Service
public class TransferService {

    private final AccountRepository accountRepository;
    private final BankTransactionRepository transactionRepository;

    public TransferService(AccountRepository accountRepository,
                           BankTransactionRepository transactionRepository) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
    }

    /**
     * TOPIC 02 (A01 Broken Access Control): {@code callerUsername} is ignored, so any
     * authenticated user can debit any account.
     * TOPIC 05 (A04 Insecure Design): no amount validation and no locking, so negative
     * amounts and concurrent transfers both misbehave.
     */
    @Transactional
    public void transfer(Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String description, String callerUsername) {
        Account from = accountRepository.findById(fromAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Source account not found"));
        Account to = accountRepository.findById(toAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Target account not found"));

        // TOPIC 02 FIX (A01): the caller may only debit an account they own.
        if (!from.getOwner().getUsername().equals(callerUsername)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not own the source account");
        }

        from.setBalance(from.getBalance().subtract(amount));
        to.setBalance(to.getBalance().add(amount));
        accountRepository.save(from);
        accountRepository.save(to);

        transactionRepository.save(
                new BankTransaction(fromAccountId, toAccountId, amount, description, Instant.now()));
    }
}

package local.bank.service;

import local.bank.domain.Account;
import local.bank.domain.AuditAction;
import local.bank.domain.AuditOutcome;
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
    private final AuditService auditService;

    public TransferService(AccountRepository accountRepository,
                           BankTransactionRepository transactionRepository,
                           AuditService auditService) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
        this.auditService = auditService;
    }

    /**
     * TOPIC 05 FIX (A04): validates the amount is positive, verifies sufficient
     * funds, and locks the account rows so concurrent transfers cannot race past
     * the balance check. Ownership enforcement (topic 02) is retained.
     */
    @Transactional
    public void transfer(Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String description, String callerUsername) {
        if (amount == null || amount.compareTo(BigDecimal.ZERO) <= 0) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "amount must be positive");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Amount must be positive");
        }
        if (fromAccountId.equals(toAccountId)) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "source and target are the same account");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Cannot transfer to the same account");
        }

        // Lock both rows in a consistent (id-ascending) order to avoid deadlock.
        Long firstId = Math.min(fromAccountId, toAccountId);
        Long secondId = Math.max(fromAccountId, toAccountId);
        Account first = accountRepository.findByIdForUpdate(firstId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        Account second = accountRepository.findByIdForUpdate(secondId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        Account from = fromAccountId.equals(firstId) ? first : second;
        Account to = fromAccountId.equals(firstId) ? second : first;

        if (!from.getOwner().getUsername().equals(callerUsername)) {
            // TOPIC 08 FIX (A09): recorded in its own transaction, because the throw
            // below rolls this one back — and an attempt that erases itself is the
            // evidence an investigator most needed.
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.DENIED,
                    fromAccountId, toAccountId, amount, "not the owner of the source account");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not own the source account");
        }
        if (from.getBalance().compareTo(amount) < 0) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "insufficient funds");
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Insufficient funds");
        }

        from.setBalance(from.getBalance().subtract(amount));
        to.setBalance(to.getBalance().add(amount));
        accountRepository.save(from);
        accountRepository.save(to);

        transactionRepository.save(
                new BankTransaction(fromAccountId, toAccountId, amount, description, Instant.now()));

        // TOPIC 08 FIX (A09): joins this transaction, so the record and the money
        // movement commit together or not at all. The description is deliberately
        // not audited — it is attacker-controlled free text (topic 04's stored-XSS
        // vector) and has no business in an audit record.
        auditService.recordSuccess(callerUsername, AuditAction.TRANSFER,
                fromAccountId, toAccountId, amount, null);
    }
}

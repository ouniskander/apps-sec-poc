package local.bank.service;

import local.bank.domain.Account;
import local.bank.domain.AuditAction;
import local.bank.domain.AuditOutcome;
import local.bank.repository.AccountRepository;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

import java.util.List;

@Service
public class AccountService {

    private final AccountRepository accountRepository;
    private final AuditService auditService;

    public AccountService(AccountRepository accountRepository, AuditService auditService) {
        this.accountRepository = accountRepository;
        this.auditService = auditService;
    }

    public List<Account> findOwnedBy(String username) {
        return accountRepository.findByOwnerUsername(username);
    }

    /**
     * TOPIC 02 FIX (A01): the caller may only read an account they own.
     */
    public Account findById(Long accountId, String callerUsername) {
        Account account = accountRepository.findById(accountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        if (!account.getOwner().getUsername().equals(callerUsername)) {
            // TOPIC 08 FIX (A09): reconnaissance is worth recording. Without this,
            // an attacker walking the account ids leaves no trace at all. Successful
            // reads are not audited — every customer checking their own balance
            // would bury the signal.
            auditService.recordFailure(callerUsername, AuditAction.ACCOUNT_READ, AuditOutcome.DENIED,
                    accountId, null, null, "not the owner of the account");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not your account");
        }
        return account;
    }
}

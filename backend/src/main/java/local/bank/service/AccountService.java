package local.bank.service;

import local.bank.domain.Account;
import local.bank.repository.AccountRepository;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

import java.util.List;

@Service
public class AccountService {

    private final AccountRepository accountRepository;

    public AccountService(AccountRepository accountRepository) {
        this.accountRepository = accountRepository;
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
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not your account");
        }
        return account;
    }
}

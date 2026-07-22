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
     * TOPIC 02 (A01 Broken Access Control): {@code callerUsername} is accepted and
     * then ignored. Any authenticated user can read any account by guessing its id.
     * The ownership check belongs here.
     */
    public Account findById(Long accountId, String callerUsername) {
        return accountRepository.findById(accountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
    }
}

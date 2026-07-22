package local.bank.web;

import local.bank.domain.Account;
import local.bank.repository.BankTransactionRepository;
import local.bank.service.AccountService;
import local.bank.web.dto.AccountDetailDto;
import local.bank.web.dto.AccountDto;
import local.bank.web.dto.TransactionDto;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountService accountService;
    private final BankTransactionRepository transactionRepository;

    public AccountController(AccountService accountService,
                             BankTransactionRepository transactionRepository) {
        this.accountService = accountService;
        this.transactionRepository = transactionRepository;
    }

    @GetMapping
    public List<AccountDto> myAccounts(@AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        return accountService.findOwnedBy(username).stream()
                .map(AccountDto::from)
                .toList();
    }

    @GetMapping("/{id}")
    public AccountDetailDto accountDetail(@PathVariable Long id,
                                          @AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        Account account = accountService.findById(id, username);

        List<TransactionDto> transactions =
                transactionRepository.findByFromAccountIdOrToAccountIdOrderByCreatedAtDesc(id, id)
                        .stream()
                        .map(transaction -> TransactionDto.from(transaction, id))
                        .toList();

        return new AccountDetailDto(account.getId(), account.getIban(), account.getBalance(),
                account.getOwner().getUsername(), transactions);
    }
}

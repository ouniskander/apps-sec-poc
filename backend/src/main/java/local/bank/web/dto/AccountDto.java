package local.bank.web.dto;

import local.bank.domain.Account;

import java.math.BigDecimal;

public record AccountDto(Long id, String iban, BigDecimal balance) {

    public static AccountDto from(Account account) {
        return new AccountDto(account.getId(), account.getIban(), account.getBalance());
    }
}

package local.bank.web.dto;

import local.bank.domain.BankTransaction;

import java.math.BigDecimal;
import java.time.Instant;

public record TransactionDto(Long id, BigDecimal amount, String description,
                             String direction, Instant createdAt) {

    public static TransactionDto from(BankTransaction transaction, Long viewedFromAccountId) {
        String direction = transaction.getFromAccountId().equals(viewedFromAccountId) ? "DEBIT" : "CREDIT";
        return new TransactionDto(transaction.getId(), transaction.getAmount(),
                transaction.getDescription(), direction, transaction.getCreatedAt());
    }
}

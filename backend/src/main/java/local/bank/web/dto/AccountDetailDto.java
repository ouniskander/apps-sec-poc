package local.bank.web.dto;

import java.math.BigDecimal;
import java.util.List;

public record AccountDetailDto(Long id, String iban, BigDecimal balance,
                               String ownerUsername, List<TransactionDto> transactions) {
}

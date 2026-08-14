package local.bank.web.dto;

import local.bank.domain.AuditEvent;

import java.math.BigDecimal;
import java.time.Instant;

public record AuditEventDto(Instant occurredAt, String actor, String action, String outcome,
                            Long fromAccountId, Long toAccountId, BigDecimal amount,
                            String detail) {

    public static AuditEventDto from(AuditEvent event) {
        return new AuditEventDto(event.getOccurredAt(), event.getActor(),
                event.getAction().name(), event.getOutcome().name(),
                event.getFromAccountId(), event.getToAccountId(),
                event.getAmount(), event.getDetail());
    }
}

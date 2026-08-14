package local.bank.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import local.bank.domain.AuditAction;
import local.bank.domain.AuditEvent;
import local.bank.domain.AuditOutcome;
import local.bank.repository.AuditEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * TOPIC 08 (A09): the audit trail. Persists one row per security-relevant event and
 * emits the same event as a structured JSON line, so a log shipper can forward it
 * without parsing prose.
 *
 * Audit failure is fail-closed: if the write throws, the exception propagates and the
 * business operation fails. A bank that cannot record a payment should not make it.
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuditEventRepository repository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditEventRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    /**
     * Success events JOIN the caller's transaction on purpose. If this committed
     * separately, a later rollback of the money movement would leave a SUCCESS row
     * for a transfer that never happened — and a trail that lies is worse than one
     * that is empty.
     */
    @Transactional
    public void recordSuccess(String actor, AuditAction action, Long fromAccountId,
                              Long toAccountId, BigDecimal amount, String detail) {
        persist(actor, action, AuditOutcome.SUCCESS, fromAccountId, toAccountId, amount, detail);
    }

    /**
     * Failure events run in their OWN transaction. The caller is about to throw, and
     * the business transaction is about to roll back; a denial recorded in that
     * transaction would vanish along with the attempt it describes — erasing exactly
     * the evidence an investigator needs.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailure(String actor, AuditAction action, AuditOutcome outcome,
                              Long fromAccountId, Long toAccountId, BigDecimal amount,
                              String detail) {
        persist(actor, action, outcome, fromAccountId, toAccountId, amount, detail);
    }

    private void persist(String actor, AuditAction action, AuditOutcome outcome,
                         Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String detail) {
        AuditEvent event = new AuditEvent(Instant.now(), actor, action, outcome,
                fromAccountId, toAccountId, amount, detail);
        repository.save(event);
        log.info("audit {}", asJson(event));
    }

    private String asJson(AuditEvent event) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("occurredAt", event.getOccurredAt().toString());
        line.put("actor", event.getActor());
        line.put("action", event.getAction().name());
        line.put("outcome", event.getOutcome().name());
        if (event.getFromAccountId() != null) {
            line.put("fromAccountId", event.getFromAccountId());
        }
        if (event.getToAccountId() != null) {
            line.put("toAccountId", event.getToAccountId());
        }
        if (event.getAmount() != null) {
            line.put("amount", event.getAmount());
        }
        if (event.getDetail() != null) {
            line.put("detail", event.getDetail());
        }
        try {
            return objectMapper.writeValueAsString(line);
        } catch (JsonProcessingException e) {
            return "{\"error\":\"audit serialization failed\"}";
        }
    }
}

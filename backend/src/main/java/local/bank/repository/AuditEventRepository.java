package local.bank.repository;

import local.bank.domain.AuditEvent;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {

    /** Newest first. Bounded so a busy trail cannot become an unbounded response. */
    List<AuditEvent> findTop50ByOrderByOccurredAtDesc();
}

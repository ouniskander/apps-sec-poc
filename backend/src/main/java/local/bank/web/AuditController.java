package local.bank.web;

import local.bank.repository.AuditEventRepository;
import local.bank.web.dto.AuditEventDto;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * TOPIC 08 (A09): the back-office view of the audit trail. Restricted to the admin
 * realm role — a trail every customer can read is its own finding, since it discloses
 * who banks here and what they move.
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final AuditEventRepository repository;

    public AuditController(AuditEventRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    @PreAuthorize("hasRole('admin')")
    public List<AuditEventDto> recent() {
        return repository.findTop50ByOrderByOccurredAtDesc().stream()
                .map(AuditEventDto::from)
                .toList();
    }
}

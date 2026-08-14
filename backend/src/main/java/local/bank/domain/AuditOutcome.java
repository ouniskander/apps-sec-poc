package local.bank.domain;

/**
 * TOPIC 08 (A09): how an attempt ended. DENIED and REJECTED are kept apart because
 * an investigator reads them differently — DENIED means someone tried something they
 * had no right to, REJECTED means a business rule refused ordinary activity.
 */
public enum AuditOutcome {
    SUCCESS,
    DENIED,
    REJECTED
}

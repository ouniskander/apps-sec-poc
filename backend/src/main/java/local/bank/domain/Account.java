package local.bank.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import org.hibernate.annotations.Check;

import java.math.BigDecimal;

// TOPIC 05 FIX (A04): a database CHECK constraint is the last line of defence
// against a negative balance, independent of application logic.
@Entity
@Check(constraints = "balance >= 0")
public class Account {

    @Id
    private Long id;

    private String iban;

    private BigDecimal balance;

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "owner_id", nullable = false)
    private Customer owner;

    protected Account() {
    }

    public Long getId() {
        return id;
    }

    public String getIban() {
        return iban;
    }

    public BigDecimal getBalance() {
        return balance;
    }

    public void setBalance(BigDecimal balance) {
        this.balance = balance;
    }

    public Customer getOwner() {
        return owner;
    }
}

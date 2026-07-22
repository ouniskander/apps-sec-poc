-- Lab identities. alice attacks, bob is the victim, admin is the escalation target.
INSERT INTO customer (id, username, full_name) VALUES
  (1, 'alice', 'Alice Martin'),
  (2, 'bob',   'Bob Durand'),
  (3, 'admin', 'Admin User');

INSERT INTO account (id, iban, balance, owner_id) VALUES
  (1001, 'FR7630001007941234567890185', 5000.00, 1),
  (2002, 'FR7630004000031234567890143', 3000.00, 2);

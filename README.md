# TLS 1.3 Handshake DFA Validator

This project models a simplified TLS 1.3 handshake using a deterministic finite automaton (DFA).

The validator checks whether TLS handshake messages appear in the expected order. Valid transitions move the DFA through the handshake states, while an invalid or unexpected message causes rejection.

## Simplified Handshake Sequence

```
ClientHello
ServerHello
EncryptedExtensions
Certificate
CertificateVerify
ServerFinished
ClientFinished
```

After the handshake reaches the accepting state, `ApplicationData` messages are allowed.

## DFA States

- `q0` - waiting for ClientHello
- `q1` - waiting for ServerHello
- `q2` - waiting for EncryptedExtensions
- `q3` - waiting for Certificate
- `q4` - waiting for CertificateVerify
- `q5` - waiting for ServerFinished
- `q6` - waiting for ClientFinished
- `q7` - handshake complete / accepting state
- `q_trap` - invalid message order

## Files

- `tls_dfa.py` - DFA implementation and example handshake
- `test_tls_dfa.py` - unit tests for valid and invalid handshake sequences

## Running the Program

From the project directory, run:

```bash
python tls_dfa.py
```

For the included valid handshake, the expected output is:

```
ACCEPTED
```

## Running the Tests

Run:

```bash
python -m unittest test_tls_dfa.py
```

The test suite contains 12 tests covering valid handshakes, application data, skipped messages, incorrect ordering, incomplete handshakes, and unknown messages.

## Project Scope

This is a simplified educational model of TLS 1.3 message ordering. It does not perform real encryption, key generation, certificate validation, or digital signature verification.

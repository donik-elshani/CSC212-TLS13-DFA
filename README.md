# TLS 1.3 Handshake DFA Validator

This project models a simplified TLS 1.3 handshake using a deterministic finite automaton (DFA).

The validator checks whether TLS handshake messages appear in the expected order. Valid transitions move the DFA through the handshake states, while an invalid or unexpected message moves the machine to a dead/trap state.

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
- `q_trap` - dead/trap state for illegal message order

The transition function is total: every state/input-symbol pair has exactly one next state. Illegal protocol events go to `q_trap`, and `q_trap` loops to itself.

## Files

- `tls_dfa.py` - DFA implementation and state-trace support
- `test_tls_dfa.py` - automated unit test suite
- `tls13_dfa.jff` - JFLAP model of the DFA
- `data_run.py` - required 30-event realistic data run
- `data_run_output.txt` - saved state trace from the data run
- `BUG_LOG.md` - two issues found during final testing and their fixes
- `requirements.txt` - dependency information

## Requirements

Python 3. No third-party packages are required.

## Running the Program

From the project directory:

```bash
python tls_dfa.py
```

Expected output for the included valid handshake:

```
ACCEPTED
```

## Running the Tests

```bash
python -m unittest test_tls_dfa.py
```

The suite contains 24 tests. It covers valid and invalid handshakes, skipped and duplicated messages, unknown messages, the accepting state, trap-state behavior, the valid handshake path, and totality of the transition function.

## Running the 30-Event Data Run

```bash
python data_run.py
```

The sequence contains one complete simplified TLS 1.3 handshake followed by 23 `ApplicationData` events, for 30 total events. The saved output is in `data_run_output.txt`.

## Project Scope

This is a simplified educational model of TLS 1.3 message ordering. It does not perform real encryption, key generation, certificate validation, digital signature verification, or full TLS transcript validation.

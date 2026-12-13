from tls_dfa import TLS13DFA


validator = TLS13DFA()

# A realistic simplified session: one complete TLS 1.3 handshake followed
# by 23 application-data events, for 30 total events.
sequence = [
    "ClientHello",
    "ServerHello",
    "EncryptedExtensions",
    "Certificate",
    "CertificateVerify",
    "ServerFinished",
    "ClientFinished",
] + ["ApplicationData"] * 23

trace = validator.trace(sequence)

print("TLS 1.3 DFA data run")
print(f"Total events: {len(sequence)}")
print("0. START -> q0")

for index, (message, state) in enumerate(trace[1:], start=1):
    print(f"{index}. {message} -> {state}")

print(f"Accepted: {validator.validate(sequence)}")

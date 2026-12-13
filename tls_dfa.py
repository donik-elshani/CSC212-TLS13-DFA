# Simplified TLS 1.3 Handshake DFA Validator


class TLS13DFA:
    def __init__(self):
        self.start_state = "q0"
        self.accept_state = "q7"
        self.trap_state = "q_trap"

        self.alphabet = (
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
            "ApplicationData",
        )

        self.states = tuple([f"q{i}" for i in range(8)] + [self.trap_state])

        # Build a total DFA transition function: every state/symbol pair
        # has exactly one next state. Illegal protocol events go to q_trap.
        self.transitions = {
            state: {symbol: self.trap_state for symbol in self.alphabet}
            for state in self.states
        }

        self.transitions["q0"]["ClientHello"] = "q1"
        self.transitions["q1"]["ServerHello"] = "q2"
        self.transitions["q2"]["EncryptedExtensions"] = "q3"
        self.transitions["q3"]["Certificate"] = "q4"
        self.transitions["q4"]["CertificateVerify"] = "q5"
        self.transitions["q5"]["ServerFinished"] = "q6"
        self.transitions["q6"]["ClientFinished"] = "q7"
        self.transitions["q7"]["ApplicationData"] = "q7"

        # The trap state is dead: every valid alphabet symbol keeps the
        # automaton in q_trap.
        for symbol in self.alphabet:
            self.transitions[self.trap_state][symbol] = self.trap_state

    def transition(self, state, message):
        if message not in self.alphabet:
            return self.trap_state
        return self.transitions[state][message]

    def trace(self, messages):
        current_state = self.start_state
        state_trace = [("START", current_state)]

        for message in messages:
            current_state = self.transition(current_state, message)
            state_trace.append((message, current_state))

        return state_trace

    def validate(self, messages):
        return self.trace(messages)[-1][1] == self.accept_state


if __name__ == "__main__":
    validator = TLS13DFA()

    handshake = [
        "ClientHello",
        "ServerHello",
        "EncryptedExtensions",
        "Certificate",
        "CertificateVerify",
        "ServerFinished",
        "ClientFinished",
    ]

    if validator.validate(handshake):
        print("ACCEPTED")
    else:
        print("REJECTED")

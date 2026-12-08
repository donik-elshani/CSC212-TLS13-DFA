# Simplified TLS 1.3 Handshake DFA Validator


class TLS13DFA:
    def __init__(self):
        self.start_state = "q0"
        self.accept_state = "q7"
        self.trap_state = "q_trap"

        self.transitions = {
            "q0": {
                "ClientHello": "q1"
            },

            "q1": {
                "ServerHello": "q2"
            },

            "q2": {
                "EncryptedExtensions": "q3"
            },

            "q3": {
                "Certificate": "q4"
            },

            "q4": {
                "CertificateVerify": "q5"
            },

            "q5": {
                "ServerFinished": "q6"
            },

            "q6": {
                "ClientFinished": "q7"
            },

            "q7": {
                "ApplicationData": "q7"
            }
        }

    def validate(self, messages):
        current_state = self.start_state

        for message in messages:

            if message in self.transitions.get(current_state, {}):
                current_state = self.transitions[current_state][message]

            else:
                current_state = self.trap_state
                break

        return current_state == self.accept_state


if __name__ == "__main__":

    validator = TLS13DFA()

    handshake = [
        "ClientHello",
        "ServerHello",
        "EncryptedExtensions",
        "Certificate",
        "CertificateVerify",
        "ServerFinished",
        "ClientFinished"
    ]

    if validator.validate(handshake):
        print("ACCEPTED")
    else:
        print("REJECTED")
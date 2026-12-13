import unittest

from tls_dfa import TLS13DFA


class TestTLS13DFA(unittest.TestCase):

    def setUp(self):
        self.validator = TLS13DFA()
        self.valid_handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]

    def test_01_valid_handshake(self):
        self.assertTrue(self.validator.validate(self.valid_handshake))

    def test_02_valid_handshake_with_application_data(self):
        self.assertTrue(
            self.validator.validate(self.valid_handshake + ["ApplicationData"])
        )

    def test_03_multiple_application_data_messages(self):
        self.assertTrue(
            self.validator.validate(
                self.valid_handshake + ["ApplicationData"] * 10
            )
        )

    def test_04_server_hello_before_client_hello(self):
        messages = [
            "ServerHello",
            "ClientHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_05_skip_server_hello(self):
        messages = [
            "ClientHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_06_skip_encrypted_extensions(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_07_skip_certificate(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_08_skip_certificate_verify(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_09_skip_server_finished(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_10_skip_client_finished(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_11_application_data_before_handshake_complete(self):
        messages = self.valid_handshake[:-1] + [
            "ApplicationData",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_12_client_finished_before_server_finished(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ClientFinished",
            "ServerFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_13_duplicate_client_hello(self):
        messages = ["ClientHello", "ClientHello"] + self.valid_handshake[1:]
        self.assertFalse(self.validator.validate(messages))

    def test_14_duplicate_server_hello(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_15_certificate_too_early(self):
        messages = [
            "ClientHello",
            "ServerHello",
            "Certificate",
            "EncryptedExtensions",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
        ]
        self.assertFalse(self.validator.validate(messages))

    def test_16_unknown_message(self):
        messages = self.valid_handshake[:4] + ["FakeMessage"] + self.valid_handshake[4:]
        self.assertFalse(self.validator.validate(messages))

    def test_17_empty_input(self):
        self.assertFalse(self.validator.validate([]))

    def test_18_single_client_hello(self):
        self.assertFalse(self.validator.validate(["ClientHello"]))

    def test_19_valid_prefixes_are_not_accepted(self):
        for length in range(len(self.valid_handshake)):
            with self.subTest(length=length):
                self.assertFalse(
                    self.validator.validate(self.valid_handshake[:length])
                )

    def test_20_handshake_message_after_completion_is_rejected(self):
        messages = self.valid_handshake + ["ClientHello"]
        self.assertFalse(self.validator.validate(messages))

    def test_21_trap_state_self_loops_for_every_symbol(self):
        for symbol in self.validator.alphabet:
            with self.subTest(symbol=symbol):
                self.assertEqual(
                    self.validator.transition(self.validator.trap_state, symbol),
                    self.validator.trap_state,
                )

    def test_22_transition_function_is_total(self):
        for state in self.validator.states:
            for symbol in self.validator.alphabet:
                with self.subTest(state=state, symbol=symbol):
                    self.assertIn(symbol, self.validator.transitions[state])
                    self.assertIn(
                        self.validator.transitions[state][symbol],
                        self.validator.states,
                    )

    def test_23_expected_valid_path_transitions(self):
        expected = [
            ("q0", "ClientHello", "q1"),
            ("q1", "ServerHello", "q2"),
            ("q2", "EncryptedExtensions", "q3"),
            ("q3", "Certificate", "q4"),
            ("q4", "CertificateVerify", "q5"),
            ("q5", "ServerFinished", "q6"),
            ("q6", "ClientFinished", "q7"),
            ("q7", "ApplicationData", "q7"),
        ]
        for state, symbol, target in expected:
            with self.subTest(state=state, symbol=symbol):
                self.assertEqual(
                    self.validator.transition(state, symbol), target
                )

    def test_24_trace_reaches_accepting_state(self):
        trace = self.validator.trace(self.valid_handshake)
        self.assertEqual(trace[-1][1], self.validator.accept_state)


if __name__ == "__main__":
    unittest.main()

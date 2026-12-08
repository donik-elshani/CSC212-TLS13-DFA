import unittest

from tls_dfa import TLS13DFA


class TestTLS13DFA(unittest.TestCase):

    def setUp(self):
        self.validator = TLS13DFA()

    def test_valid_handshake(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertTrue(self.validator.validate(handshake))

    def test_valid_handshake_with_application_data(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
            "ApplicationData"
        ]

        self.assertTrue(self.validator.validate(handshake))

    def test_multiple_application_data_messages(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished",
            "ApplicationData",
            "ApplicationData",
            "ApplicationData"
        ]

        self.assertTrue(self.validator.validate(handshake))

    def test_server_hello_before_client_hello(self):
        handshake = [
            "ServerHello",
            "ClientHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_skip_server_hello(self):
        handshake = [
            "ClientHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_skip_encrypted_extensions(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "Certificate",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_skip_certificate(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_skip_certificate_verify(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_application_data_before_finished(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ApplicationData",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_client_finished_before_server_finished(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "CertificateVerify",
            "ClientFinished",
            "ServerFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_incomplete_handshake(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions"
        ]

        self.assertFalse(self.validator.validate(handshake))

    def test_unknown_message(self):
        handshake = [
            "ClientHello",
            "ServerHello",
            "EncryptedExtensions",
            "Certificate",
            "FakeMessage",
            "CertificateVerify",
            "ServerFinished",
            "ClientFinished"
        ]

        self.assertFalse(self.validator.validate(handshake))


if __name__ == "__main__":
    unittest.main()
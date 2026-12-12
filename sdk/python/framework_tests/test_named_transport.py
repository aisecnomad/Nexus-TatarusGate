"""Hosted CI must also exercise filesystem sockets; no transport mocking here."""

import test_middleware_client as transport


class NamedTransportTests(transport.TransportTests):
    named = True

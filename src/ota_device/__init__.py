"""Simulated device: a reference for firmware authors and the target of the attack tests.

It verifies metadata with its own code instead of the server's TUF library, so a mistake in
one is not repeated in the other. docs/update-trust.md describes the protocol.
"""

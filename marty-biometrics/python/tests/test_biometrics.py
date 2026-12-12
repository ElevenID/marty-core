# Tests for marty_biometrics Python bindings.
"""Import smoke test for the marty_biometrics package."""


def test_import():
    """Test that the module can be imported."""
    import marty_biometrics
    assert marty_biometrics is not None

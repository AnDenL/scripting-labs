import pytest


def reaches_limit(count, limit):
    return count >= limit
@pytest.mark.parametrize("count, expected", [(2, False), (3, True), (4, True)])

def test_reaches_limit(count, expected):
    assert reaches_limit(count, 3) is expected

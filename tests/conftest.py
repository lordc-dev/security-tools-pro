"""Shared pytest fixtures.

The roots sandbox (core/roots.py, unified with Filesystem Pro) is fail-closed
by default: with no configured roots and no client roots, every path is
denied. The existing suite exercises scanners and validators, not the
sandbox, so it runs unrestricted by default; tests/test_roots.py manages its
own RootsManager instances and policies explicitly.
"""

from __future__ import annotations

import pytest

from core.roots import RootsPolicy, roots_manager


@pytest.fixture(autouse=True)
def unrestricted_roots_by_default():
    original_policy = roots_manager.policy
    roots_manager.policy = RootsPolicy(is_unrestricted=True)
    yield
    roots_manager.policy = original_policy

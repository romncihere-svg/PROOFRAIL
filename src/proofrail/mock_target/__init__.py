"""Configurable Chaos & Multi-Class External Target Mock Service."""

from proofrail.mock_target.app import create_mock_target_app
from proofrail.mock_target.state import FaultConfig, MockTargetState

__all__ = ["FaultConfig", "MockTargetState", "create_mock_target_app"]

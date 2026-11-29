"""Worker process instance identity and lease ownership coordination.

Provides unique, stable process-level worker instance identification bound to
authenticated agent principals, preventing multiple processes belonging to the
same agent from sharing or colliding over lease ownership.

Architecture & Client Responsibilities:
1. Every worker process must generate a cryptographically random, unique worker
   instance identity once at process boot.
2. The worker client must retain this identity in memory for the lifetime of its
   operating system process.
3. The worker client must send this identity on every lease operation:
   - Acquisition: POST /api/v1/executions/{id}/lease/acquire
   - Renewal (heartbeat): POST /api/v1/executions/{id}/lease/renew
   - Release: POST /api/v1/executions/{id}/lease/release
   - Dispatch Gate Verification: GET /api/v1/executions/{id}/dispatch/gate
   - Outcome Reporting: POST /api/v1/executions/{id}/dispatch/outcome
   The identity may be transmitted via the HTTP header 'X-Worker-Instance-ID' or
   the request body/query parameter 'worker_instance_id'.
4. Missing, empty, or malformed worker instance identities fail closed (HTTP 422).
5. No shared defaults (such as 'default-{principal_id}') or derivation from agent
   credentials are ever permitted.
6. Upon process restart or OS fork, identity rotates to a fresh value, immediately
   fencing out the previous or parent process from active leases.
"""

from __future__ import annotations

import os
import re
import secrets
import threading

from proofrail.core.errors import WorkerInstanceIdentityError

__all__ = [
    "WORKER_INSTANCE_ID_REGEX",
    "WorkerInstanceIdentity",
    "WorkerInstanceIdentityError",
    "validate_worker_instance_id",
]

WORKER_INSTANCE_ID_REGEX = r"^[a-zA-Z0-9_\-\.:]{1,128}$"
_COMPILED_PATTERN = re.compile(WORKER_INSTANCE_ID_REGEX)


def validate_worker_instance_id(instance_id: str | None) -> str:
    """Validate that a worker instance identity is present, non-empty, and well-formed.

    Rules:
    - Must be a non-empty string.
    - Length must be between 1 and 128 characters inclusive.
    - Must contain only alphanumeric characters, underscores, hyphens, periods, or colons.
    - Raises WorkerInstanceIdentityError (HTTP 422) if invalid.

    Returns the stripped, validated worker instance ID.
    """
    if not instance_id or not instance_id.strip():
        raise WorkerInstanceIdentityError(
            "Worker instance identity is required. Provide 'X-Worker-Instance-ID' header or 'worker_instance_id' parameter."
        )

    val = instance_id.strip()
    if len(val) > 128 or not _COMPILED_PATTERN.match(val):
        raise WorkerInstanceIdentityError(
            f"Worker instance identity '{val}' is invalid: must be 1-128 characters matching {WORKER_INSTANCE_ID_REGEX}"
        )

    return val


class WorkerInstanceIdentity:
    """Manages unique process-lifetime worker instance identification.

    Each worker process generates a cryptographically random unique instance
    identifier at boot, which remains stable for the lifetime of that worker process.
    Environment variables are never used to share static IDs across processes;
    every process invocation produces a distinct, high-entropy identity.

    Fork safety & Process Isolation:
    - Cached identity is bound to the generating operating system process ID (PID).
    - If a process forks (e.g. os.fork), get_instance_id() detects that the current
      PID differs from the cached owner PID and automatically generates a fresh identity.
    - Double-checked thread locking guarantees thread safety across concurrent callers.
    - An explicit os.register_at_fork handler resets child state where supported.
    """

    _current_instance_id: str | None = None
    _owner_pid: int | None = None
    _lock: threading.Lock = threading.Lock()

    @classmethod
    def get_instance_id(cls) -> str:
        """Retrieve the stable worker instance ID for the current process lifetime.

        Generates a fresh cryptographically random ID on first access or when
        an OS process fork is detected, and caches it for the remaining process lifetime.
        Thread-safe and fork-safe.
        """
        current_pid = os.getpid()
        if cls._current_instance_id is not None and cls._owner_pid == current_pid:
            return cls._current_instance_id

        with cls._lock:
            # Double-check inside lock
            if cls._current_instance_id is not None and cls._owner_pid == current_pid:
                return cls._current_instance_id
            cls._current_instance_id = cls.generate_instance_id()
            cls._owner_pid = current_pid
            return cls._current_instance_id

    @classmethod
    def generate_instance_id(cls, prefix: str = "wrk-inst") -> str:
        """Generate a new unique, cryptographically random worker instance identifier.

        Guarantees that distinct processes—even those sharing identical environment
        configurations—always generate distinct instance identities.
        """
        token = secrets.token_hex(16)
        return f"{prefix}-{token}"

    @classmethod
    def rotate_instance_id(cls, prefix: str = "wrk-inst") -> str:
        """Simulate or execute process restart rotation by generating a fresh ID."""
        with cls._lock:
            cls._current_instance_id = cls.generate_instance_id(prefix=prefix)
            cls._owner_pid = os.getpid()
            return cls._current_instance_id

    @classmethod
    def reset(cls) -> None:
        """Reset the cached instance ID and owner PID (primarily for test isolation)."""
        with cls._lock:
            cls._current_instance_id = None
            cls._owner_pid = None


def _after_fork_in_child() -> None:
    """Clear cached instance identity and reinitialize lock in child process after fork."""
    WorkerInstanceIdentity._current_instance_id = None
    WorkerInstanceIdentity._owner_pid = None
    WorkerInstanceIdentity._lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    try:
        os.register_at_fork(after_in_child=_after_fork_in_child)
    except (AttributeError, RuntimeError):
        pass

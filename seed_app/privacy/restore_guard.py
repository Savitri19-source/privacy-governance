"""CLI entry point: python -m privacy.restore_guard (from seed_app/)."""

from .restore import main, reapply_suppressed

__all__ = ["main", "reapply_suppressed"]

if __name__ == "__main__":
    main()

"""Entrypoint shim: re-exports the foreground app so firmware probes `venice_foreground`.

The real app lives in foreground.py. This file only forwards the module
contents and the --verify path, matching the exa precedent.
"""

from foreground import app, main, verify

__all__ = ["app", "main", "verify"]

if __name__ == "__main__":
    raise SystemExit(main())

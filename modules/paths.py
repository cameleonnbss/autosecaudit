"""Filesystem layout, aware of a frozen (PyInstaller) build.

Two roots
---------
* ``bundle_root()`` — read-only files shipped with the tool: ``config.yaml``,
  ``config/rules.yaml`` and the ``wordlists`` directory. In a one-file
  executable these live in the temporary extraction directory
  (``sys._MEIPASS``).
* ``state_root()`` — writable files created at runtime: authorization records,
  signing key, audit log, ``logs/`` and ``reports/``. In a one-file executable
  this is the folder that contains the ``.exe`` itself, because the extraction
  directory is deleted when the process exits.

When the tool runs from source both roots are the repository directory.
"""
from __future__ import annotations

import os
import sys


def is_frozen() -> bool:
    """True when running from a PyInstaller executable."""
    return bool(getattr(sys, "frozen", False))


def repository_root() -> str:
    """Directory that contains ``autosecaudit.py``."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bundle_root() -> str:
    """Directory that holds read-only data files."""
    if is_frozen():
        return getattr(
            sys, "_MEIPASS",
            os.path.dirname(os.path.abspath(sys.executable)),
        )
    return repository_root()


def state_root() -> str:
    """Directory for writable state: records, key, audit log, outputs."""
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    return repository_root()


def bundled_path(*parts: str) -> str:
    """Absolute path to a read-only resource inside the bundle."""
    return os.path.join(bundle_root(), *parts)


def state_path(*parts: str) -> str:
    """Absolute path to a writable runtime file next to the executable."""
    return os.path.join(state_root(), *parts)


def prepare_environment() -> None:
    """Run from the executable folder so outputs stay next to the ``.exe``.

    ``reports/``, ``logs/`` and the default output paths are relative. Without
    this, a double-clicked executable would write them into whatever directory
    the shell happened to use.
    """
    if not is_frozen():
        return
    try:
        os.chdir(state_root())
    except OSError:
        pass

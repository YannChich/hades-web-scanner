"""Single source of truth for Hades' version.

Both the runtime (``main.py``/``--version``) and the packaging metadata
(``pyproject.toml``'s dynamic ``version``) read from here, so the version is
declared in exactly one place.
"""

__version__ = "1.0.0"

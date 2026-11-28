"""The opt-in hardening switches an operator sets in the environment.

A value the parser does not know raises, so a typo never leaves a lock off by accident. This
is the Python twin of ``rine-core/src/consent-env.ts``; ``rine-core/test/fixtures/
consent-switch-vectors.json`` pins both.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

#: ``RINE_ENFORCE_OVERSIGHT``: honour an agent's ``human_oversight`` flag with a confirm.
ENFORCE_OVERSIGHT_ENV = "RINE_ENFORCE_OVERSIGHT"

_OFF = ("", "0", "false")
_ON = ("1", "true")


class ConsentEnvError(ValueError):
    """A consent switch carried a value that is not one of the accepted ones."""

    def __init__(self, variable: str, value: str) -> None:
        self.variable = variable
        self.value = value
        super().__init__(
            f"{variable}={value!r} is not recognised: use 1, true, 0, false, or leave it unset"
        )


def read_switch(variable: str, env: Mapping[str, str] | None = None) -> str | None:
    """What ``variable`` holds, or ``None`` when it is unset or says off (empty, 0, false)."""
    value = (os.environ if env is None else env).get(variable)
    return None if value is None or value in _OFF else value


def _switch(variable: str, env: Mapping[str, str] | None) -> bool:
    value = read_switch(variable, env)
    if value is None:
        return False
    if value in _ON:
        return True
    raise ConsentEnvError(variable, value)


def oversight_from_env(env: Mapping[str, str] | None = None) -> bool:
    """Whether ``RINE_ENFORCE_OVERSIGHT`` is on; any value but 1, true, 0, false raises."""
    return _switch(ENFORCE_OVERSIGHT_ENV, env)

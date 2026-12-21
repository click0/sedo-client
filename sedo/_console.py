"""
Console helpers shared by every CLI entry point of sedo-client.

Author:   Vladyslav V. Prodan
Contact:  github.com/click0
Phone:    +38(099)6053340
Version:  0.38
License:  BSD 3-Clause "New" or "Revised" License
Year:     2025-2026
"""

import contextlib
import os
import sys
import unicodedata
from typing import Optional

__all__ = ["force_utf8_io", "read_pin", "pin_problem", "check_pin", "module_from_env",
           "error_exit", "same_file",
           "PIN_ENV", "MODULE_ENV", "MODULE_DIRS_ENV"]

# Environment variable every CLI accepts instead of --pin (argv is visible in
# the process list; the environment of another user's process is not).
PIN_ENV = "SEDO_PIN"

# The PKCS#11 module path, same meaning as --module (which wins when both are
# given). Lets Ansible / Task Scheduler configure the module once per host.
MODULE_ENV = "SEDO_MODULE"

# Extra directories for module auto-discovery, os.pathsep-separated (";" on
# Windows). Searched BEFORE the built-in list; see pkcs11_signer.module_candidates.
MODULE_DIRS_ENV = "SEDO_MODULE_DIRS"


def force_utf8_io() -> None:
    """
    Ensure stdout/stderr can print emoji and Cyrillic on Windows consoles.

    Ukrainian Windows uses cp866/cp1251 by default, where printing characters
    like ✓ 📄 ❌ raises UnicodeEncodeError and crashes the program. Reconfigure
    the streams to UTF-8 with replacement so output never crashes.

    Single implementation — call it first thing in every ``main()``; do not
    copy the loop inline (it used to live in four places and drifted).
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def read_pin(argv_pin: Optional[str], prompt: str = "Token PIN: ",
             env_vars=(PIN_ENV,)) -> str:
    """
    Resolve the token PIN: ``--pin`` → ``$SEDO_PIN`` → interactive prompt.

    An empty result is a hard error, never "carry on without a PIN":

    - Enter at the prompt, or getpass reading EOF from a non-tty, gives "".
      The opensc CLI then silently skipped --sign/--get-cert and exited 0.
    - The PyKCS11 backends would pass "" to C_Login. On Almaz-1K a failed
      C_Login spends one of the 15 attempts before the key is destroyed —
      an empty PIN is a guaranteed failure, so it must never reach the token.

    ``env_vars``: environment variables tried in order (default: SEDO_PIN;
    sedo_config passes the profile-specific ones, or none).

    A PIN with what nobody types (see pin_problem) is refused the same way.

    Raises SystemExit (exit code 2, like an argparse usage error).
    """
    pin, source = argv_pin, "--pin"
    for var in env_vars:
        if pin:
            break
        pin, source = os.environ.get(var), f"${var}"
    if not pin:
        import getpass
        try:
            pin = getpass.getpass(prompt)
        except EOFError:
            pin = ""
        source = "the prompt"
    if not pin:
        print(f"❌ Empty PIN — not sending it to the token (a failed login "
              f"spends one of the PIN attempts). Use --pin, ${PIN_ENV} or "
              f"type it at the prompt.", file=sys.stderr)
        raise SystemExit(2)
    return check_pin(pin, source)


def pin_problem(pin: str) -> Optional[str]:
    """
    What in ``pin`` nobody types, or None. Never quotes the PIN.

    pin_file is read strictly (config._read_pin_file), but a PIN from the
    environment or --pin went to C_Login as it was, and these are routine:

    - ``export SEDO_PIN=$(cat pin.txt)`` of a file saved on Windows: $(…)
      drops the LF and keeps the CR, "1234\\r";
    - cmd ``set SEDO_PIN=1234 && sedo-client …``: the space before && is part
      of the value, "1234 ";
    - a PIN copied from a document or a chat, with a zero-width space or a
      no-break space at the end.

    Each is a wrong PIN on every run, one of the 15 attempts of an Almaz-1K
    each time, so it is refused before the token sees it. A space inside the
    PIN is allowed.
    """
    if pin != pin.strip():
        return ("leading or trailing whitespace (cmd keeps the space before && in "
                "`set VAR=… && …`; $(cat file) keeps the CR of a Windows line end)")
    if any(unicodedata.category(ch).startswith("C") for ch in pin):
        return "control or invisible characters (a line break, a NUL, a zero-width character)"
    return None


def check_pin(pin: str, source: str) -> str:
    """``pin`` unchanged, or exit 2 naming ``source`` (never the PIN) and the problem."""
    problem = pin_problem(pin)
    if problem:
        print(f"❌ The PIN from {source} has {problem} — not sending it to the token "
              f"(a failed login spends one of the PIN attempts).", file=sys.stderr)
        raise SystemExit(2)
    return pin


@contextlib.contextmanager
def error_exit(*errors):
    """
    ``❌ message`` and exit code 1 for the expected failures of a standalone CLI
    (no module, no token, a wrong PIN, a missing file). They came out as a
    traceback, the useful line last. Anything not in ``errors`` still does:
    that is a bug to be reported, not a message for the operator.
    """
    try:
        yield
    except errors as e:
        print(f"❌ {e}", file=sys.stderr)
        raise SystemExit(1) from e


def same_file(source, out) -> bool:
    """
    True when ``out`` is ``source``: writing the signature there would replace
    the document that was just signed. Links and other spellings of the path count.
    """
    return os.path.exists(out) and os.path.samefile(source, out)


def module_from_env(argv_module: Optional[str]) -> Optional[str]:
    """``--module`` if given, else ``$SEDO_MODULE``, else None (auto-discovery)."""
    return argv_module or os.environ.get(MODULE_ENV) or None

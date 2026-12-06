"""OS account identity; policy ownership must not come from USER/LOGNAME."""
from __future__ import annotations

import os


def current_user() -> str:
    if os.name != "nt":
        import pwd
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except KeyError:
            return str(os.getuid())
    import ctypes
    from ctypes import wintypes
    # NameSamCompatible returns DOMAIN\user, matching psutil's Windows username.
    size = wintypes.ULONG(1024)
    value = ctypes.create_unicode_buffer(size.value)
    if ctypes.windll.secur32.GetUserNameExW(2, value, ctypes.byref(size)):
        return value.value
    return "unknown"

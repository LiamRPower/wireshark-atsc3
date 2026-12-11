# libhdhomerun

[libhdhomerun](https://github.com/Silicondust/libhdhomerun) release 20261204,
used by the `hdhomerun_alp` extcaps. LGPL-2.1-or-later; see [COPYING](COPYING).
Note: `hdhomerun_os_windows.c` now includes `<bcrypt.h>` in this usage, which
`windows.h` does not provide when `WIN32_LEAN_AND_MEAN` is defined.

Not from libhdhomerun: `jsmn.h` (MIT) and `fixups_strnstr.*` (BSD-3-Clause,
from FreeBSD). Licenses are in file headers.

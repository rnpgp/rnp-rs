/*
 * nmake-shim.c — translate nmake-style args to GNU make args and exec
 * mingw32-make. Workaround for randombit/botan-rs#218 (botan-src selects
 * nmake on every Windows build by cfg(target_os = "windows"), but nmake
 * only exists inside a Visual Studio developer environment, and under
 * MSYS2/UCRT64 Botan's configure.py emits a GNU Makefile nmake could not
 * parse anyway). This shim lets the vendored Windows leg build Botan 3.14
 * without waiting for the upstream fix; it is removed when the fix ships.
 *
 * botan-src invokes:  nmake /NOLOGO /F <build_dir>/Makefile libs
 * we translate to:    mingw32-make -f <build_dir>/Makefile libs
 *
 * /NOLOGO is nmake's quiet flag (dropped); /F is nmake's forced-rebuild
 * flag (dropped — GNU make has no equivalent); the makefile and the target
 * pass through verbatim. Every other argument (including any future nmake
 * flag forms) also passes through so the shim never silently eats an arg.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

int main(int argc, char **argv)
{
  static char *out[4096];
  int n = 0;
  const char *mk = getenv("NMAKE_SHIM_MAKE");
  if (!mk || !*mk)
    mk = "mingw32-make";
  out[n++] = (char *) mk;
  out[n++] = (char *) "-f";
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (!strcmp(a, "/NOLOGO"))
      continue;
    if (!strcmp(a, "/F"))
      continue;
    out[n++] = (char *) a;
  }
  out[n] = NULL;
  execvp(mk, out);
  fprintf(stderr, "nmake-shim: cannot exec %s: %s\n", mk, strerror(errno));
  return 127;
}

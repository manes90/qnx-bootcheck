/* Minimal QNX 8.0 demo program: plain POSIX C, no QNX-only APIs.
 * Build with the SDP 8.0 toolchain:
 *   qcc -Vgcc_ntoaarch64le -O2 -o hello hello.c
 */
#include <stdio.h>
#include <sys/utsname.h>

int main(void)
{
    struct utsname u;
    if (uname(&u) == 0)
        printf("hello from %s %s (%s)\n", u.sysname, u.release, u.machine);
    else
        puts("hello from QNX");
    return 0;
}

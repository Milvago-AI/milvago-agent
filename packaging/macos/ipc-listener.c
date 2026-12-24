#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>

int milvago_ipc_is_listening_unix_socket(int descriptor) {
    struct socket_fdinfo info = {0};
    /* Darwin defines SO_ACCEPTCONN but does not expose it via getsockopt. */
    if (descriptor < 0 || proc_pidfdinfo(getpid(), descriptor,
            PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != (int)sizeof(info)) {
        return 0;
    }
    return info.psi.soi_family == AF_UNIX && info.psi.soi_type == SOCK_STREAM &&
        info.psi.soi_kind == SOCKINFO_UN &&
        (info.psi.soi_options & SO_ACCEPTCONN) != 0;
}

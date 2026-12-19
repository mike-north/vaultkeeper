/*
 * Extract peer audit-token fields and process birth metadata using SDK types.
 */
#include <bsm/libbsm.h>
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>

/*
 * Return the PID and generation from the same query. Each field describes
 * the process resolved for the peer socket at the time of the query.
 */
int vk_darwin_peer_token(int fd, pid_t *pid, int32_t *version) {
    audit_token_t token;
    socklen_t size = sizeof(token);

    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) != 0) {
        return errno;
    }
    if (size != sizeof(token)) {
        return EINVAL;
    }
    *pid = audit_token_to_pid(token);
    *version = audit_token_to_pidversion(token);
    return 0;
}

/*
 * On success, supply the live process's parent and its birth time. Use
 * KERN_PROC_PID because libproc's full BSD info requires a matching UID or
 * elevated privileges. The Rust adapter asks libproc for the executable.
 */
int vk_darwin_process_start(pid_t pid, pid_t *parent, uint64_t *start) {
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    struct kinfo_proc info;
    size_t size = sizeof(info);

    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0 ||
        size != sizeof(info) || info.kp_proc.p_pid != pid ||
        info.kp_proc.p_stat == SZOMB) {
        return 0;
    }
    *parent = info.kp_eproc.e_ppid;
    *start = (uint64_t)info.kp_proc.p_starttime.tv_sec * UINT64_C(1000000) +
             (uint64_t)info.kp_proc.p_starttime.tv_usec;
    return 1;
}

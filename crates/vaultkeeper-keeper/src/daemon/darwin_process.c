/*
 * Expose only the process facts that Darwin's public sysctl reports across
 * user boundaries. The SDK owns the layout of kinfo_proc.
 */
#include <stdint.h>
#include <sys/sysctl.h>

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

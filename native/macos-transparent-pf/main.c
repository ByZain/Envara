/* Minimal macOS transparent PF + utun + dedicated-GID helper.
 *
 * Subcommands:
 *   --authorize <node_path> <daemon_script>
 *       Requests macOS administrator authorization via Security.framework,
 *       spawns self as root with --run-helper, and bridges stdin/stdout <-> commPipe.
 *   --run-helper <node_path> <daemon_script>
 *       Runs as root (invoked by AuthorizationExecuteWithPrivileges) and execs
 *       the bundled Node.js root-daemon script with stdin/stdout on commPipe.
 *   --open-utun <ipv4> <mtu> --exec <mihomo_path> [args...]
 *       Opens a free utunN, configures <ipv4>/32 + MTU (no default route),
 *       prints {"utun":"utunN"}\n, waits for "GO\n" on stdin, moves utun FD to
 *       fd 3, and execs mihomo. Closing mihomo automatically destroys utunN.
 *   --spawn-gid <uid> <gid> <cwd> -- <executable> [args...]
 *       Drops privileges to (uid, sole gid), closes extra FDs, and execs the
 *       target application directly inside the caller's GUI session.
 *   --kill-gid <gid> <0|SIGTERM|SIGKILL>
 *       Counts or signals every process whose gid/rgid/svgid matches <gid>.
 */
#include <Security/Authorization.h>
#include <Security/AuthorizationTags.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <unistd.h>

#define MIN_REALM_GID 7100U
#define MAX_REALM_GID 7999U

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static int parse_u32(const char *raw, uint32_t *out) {
    if (!raw || !*raw || raw[0] == '-') return 0;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(raw, &end, 10);
    if (errno || !end || *end || v > UINT32_MAX) return 0;
    *out = (uint32_t)v;
    return 1;
}

static int resolve_self_path(char out[PATH_MAX]) {
    char raw[PATH_MAX];
    uint32_t size = sizeof(raw);
    if (_NSGetExecutablePath(raw, &size) != 0) return -1;
    if (!realpath(raw, out)) return -1;
    return 0;
}

static int write_all_fd(int fd, const unsigned char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void close_extra_fds(int keep_fd) {
    int needed = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
    if (needed > 0 && needed <= 8 * 1024 * 1024) {
        size_t cap = (size_t)needed + sizeof(struct proc_fdinfo) * 32;
        struct proc_fdinfo *fds = malloc(cap);
        if (fds) {
            int bytes = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, (int)cap);
            if (bytes > 0) {
                size_t count = (size_t)bytes / sizeof(*fds);
                for (size_t i = 0; i < count; i++) {
                    int fd = fds[i].proc_fd;
                    if (fd >= 3 && fd != keep_fd) close(fd);
                }
            }
            free(fds);
            return;
        }
    }
    for (int fd = 3; fd < 1024; fd++) {
        if (fd != keep_fd) close(fd);
    }
}

static int cmd_authorize(const char *node_path, const char *daemon_script) {
    char self_path[PATH_MAX];
    if (resolve_self_path(self_path) != 0) {
        printf("{\"type\":\"auth_error\",\"code\":\"APPLICATION_ROUTING_UNAVAILABLE\"}\n");
        fflush(stdout);
        return 1;
    }

    AuthorizationRef ref = NULL;
    OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
    if (status == errAuthorizationSuccess) {
        const char *prompt = "境舱需要管理员权限来为附加软件建立独立的网络透明隧道（不影响本机其他网络）。\n";
        AuthorizationItem right = { kAuthorizationRightExecute, 0, NULL, 0 };
        AuthorizationRights rights = { 1, &right };
        AuthorizationItem env_item = { kAuthorizationEnvironmentPrompt, strlen(prompt), (void *)prompt, 0 };
        AuthorizationEnvironment env = { 1, &env_item };
        status = AuthorizationCopyRights(ref, &rights, &env,
            kAuthorizationFlagInteractionAllowed | kAuthorizationFlagExtendRights, NULL);
    }

    FILE *comm = NULL;
    if (status == errAuthorizationSuccess) {
        char *args[] = { "--run-helper", (char *)node_path, (char *)daemon_script, NULL };
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        status = AuthorizationExecuteWithPrivileges(ref, self_path, kAuthorizationFlagDefaults, args, &comm);
#pragma clang diagnostic pop
    }

    if (status != errAuthorizationSuccess || !comm) {
        if (ref) AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
        const char *code = (status == errAuthorizationCanceled)
            ? "APPLICATION_ROUTING_AUTHORIZATION_CANCELED"
            : (status == errAuthorizationDenied)
                ? "APPLICATION_ROUTING_AUTHORIZATION_DENIED"
                : "APPLICATION_ROUTING_AUTHORIZATION_REQUIRED";
        printf("{\"type\":\"auth_error\",\"code\":\"%s\"}\n", code);
        fflush(stdout);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);

    int comm_fd = fileno(comm);
    int stdin_open = 1;
    int comm_open = 1;
    unsigned char buf[16384];

    while (!g_stop && comm_open) {
        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int comm_idx = -1, stdin_idx = -1;

        comm_idx = (int)nfds;
        pfds[nfds].fd = comm_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        if (stdin_open) {
            stdin_idx = (int)nfds;
            pfds[nfds].fd = STDIN_FILENO;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int ready = poll(pfds, nfds, 250);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;

        if (comm_idx >= 0 && (pfds[comm_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(comm_fd, buf, sizeof(buf));
            if (n > 0) {
                if (write_all_fd(STDOUT_FILENO, buf, (size_t)n) != 0) break;
            } else if (n == 0 || (n < 0 && errno != EINTR)) {
                comm_open = 0;
            }
        }
        if (stdin_idx >= 0 && (pfds[stdin_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                if (write_all_fd(comm_fd, buf, (size_t)n) != 0) break;
            } else if (n == 0 || (n < 0 && errno != EINTR)) {
                stdin_open = 0;
                /* Signal EOF to root daemon's stdin while still reading final replies. */
                (void)shutdown(comm_fd, SHUT_WR);
            }
        }
    }

    fclose(comm);
    AuthorizationFree(ref, kAuthorizationFlagDefaults);
    return 0;
}

static int cmd_run_helper(const char *node_path, const char *daemon_script) {
    if (geteuid() != 0) return 126;
    if (setgid(0) != 0 || setuid(0) != 0) return 126;
    char self_path[PATH_MAX];
    if (resolve_self_path(self_path) != 0) return 126;
    char *argv[] = { (char *)node_path, (char *)daemon_script, self_path, NULL };
    execv(node_path, argv);
    return 127;
}

static int open_and_configure_utun(const char *ipv4_str, uint32_t mtu, char out_name[IFNAMSIZ]) {
    struct in_addr ipv4;
    if (!ipv4_str || inet_pton(AF_INET, ipv4_str, &ipv4) != 1 || mtu < 1280 || mtu > 9000) {
        errno = EINVAL;
        return -1;
    }
    uint32_t host_addr = ntohl(ipv4.s_addr);
    if ((host_addr & 0xfffe0000U) != 0xc6120000U) {
        errno = EINVAL;
        return -1;
    }

    struct ifaddrs *addrs = NULL;
    if (getifaddrs(&addrs) != 0) return -1;
    for (struct ifaddrs *it = addrs; it; it = it->ifa_next) {
        if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET &&
            ((struct sockaddr_in *)it->ifa_addr)->sin_addr.s_addr == ipv4.s_addr) {
            freeifaddrs(addrs);
            errno = EADDRINUSE;
            return -1;
        }
    }
    freeifaddrs(addrs);

    int tun = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (tun < 0) return -1;

    struct ctl_info info;
    memset(&info, 0, sizeof(info));
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    if (ioctl(tun, CTLIOCGINFO, &info) != 0) {
        int e = errno; close(tun); errno = e; return -1;
    }

    struct sockaddr_ctl addr;
    memset(&addr, 0, sizeof(addr));
    addr.sc_len = sizeof(addr);
    addr.sc_family = AF_SYSTEM;
    addr.ss_sysaddr = AF_SYS_CONTROL;
    addr.sc_id = info.ctl_id;
    addr.sc_unit = 0; /* Request next free utun unit. */
    if (connect(tun, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno; close(tun); errno = e; return -1;
    }

    socklen_t len = IFNAMSIZ;
    memset(out_name, 0, IFNAMSIZ);
    if (getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, out_name, &len) != 0 ||
        strncmp(out_name, "utun", 4) != 0) {
        int e = errno ? errno : EIO; close(tun); errno = e; return -1;
    }

    int cfg = socket(AF_INET, SOCK_DGRAM, 0);
    if (cfg < 0) { int e = errno; close(tun); errno = e; return -1; }

    struct ifreq req;
    memset(&req, 0, sizeof(req));
    strlcpy(req.ifr_name, out_name, sizeof(req.ifr_name));
    req.ifr_mtu = (int)mtu;
    if (ioctl(cfg, SIOCSIFMTU, &req) != 0) {
        int e = errno; close(cfg); close(tun); errno = e; return -1;
    }

    struct ifaliasreq alias;
    memset(&alias, 0, sizeof(alias));
    strlcpy(alias.ifra_name, out_name, sizeof(alias.ifra_name));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    sin.sin_addr = ipv4;
    memcpy(&alias.ifra_addr, &sin, sizeof(sin));
    memcpy(&alias.ifra_broadaddr, &sin, sizeof(sin));
    sin.sin_addr.s_addr = htonl(0xffffffffU); /* /32 only: never alter default route. */
    memcpy(&alias.ifra_mask, &sin, sizeof(sin));
    if (ioctl(cfg, SIOCAIFADDR, &alias) != 0) {
        int e = errno; close(cfg); close(tun); errno = e; return -1;
    }

    memset(&req, 0, sizeof(req));
    strlcpy(req.ifr_name, out_name, sizeof(req.ifr_name));
    if (ioctl(cfg, SIOCGIFFLAGS, &req) != 0) {
        int e = errno; close(cfg); close(tun); errno = e; return -1;
    }
    req.ifr_flags |= IFF_UP;
    if (ioctl(cfg, SIOCSIFFLAGS, &req) != 0) {
        int e = errno; close(cfg); close(tun); errno = e; return -1;
    }
    close(cfg);
    return tun;
}

static int cmd_open_utun(int argc, char **argv) {
    /* --open-utun <ipv4> <mtu> --exec <mihomo> [args...] */
    if (geteuid() != 0 || argc < 6 || strcmp(argv[4], "--exec") != 0) return 2;
    uint32_t mtu = 0;
    if (!parse_u32(argv[3], &mtu)) return 2;

    char ifname[IFNAMSIZ];
    int tun = open_and_configure_utun(argv[2], mtu, ifname);
    if (tun < 0) {
        printf("{\"ok\":false,\"errno\":%d}\n", errno);
        fflush(stdout);
        return 1;
    }

    printf("{\"ok\":true,\"utun\":\"%s\"}\n", ifname);
    fflush(stdout);

    /* Wait for parent to write config.json with device=utunN and send GO\n. */
    char line[32];
    if (!fgets(line, sizeof(line), stdin) || strncmp(line, "GO", 2) != 0) {
        close(tun);
        return 1;
    }

    if (tun != 3) {
        if (dup2(tun, 3) < 0) { close(tun); return 1; }
        close(tun);
        tun = 3;
    }
    int flags = fcntl(3, F_GETFD);
    if (flags >= 0) (void)fcntl(3, F_SETFD, flags & ~FD_CLOEXEC);

    int nullfd = open("/dev/null", O_RDWR);
    if (nullfd >= 0) {
        (void)dup2(nullfd, STDIN_FILENO);
        (void)dup2(nullfd, STDOUT_FILENO);
        (void)dup2(nullfd, STDERR_FILENO);
        if (nullfd > 2 && nullfd != 3) close(nullfd);
    }
    close_extra_fds(3);

    execv(argv[5], &argv[5]);
    return 127;
}

static int cmd_spawn_gid(int argc, char **argv) {
    /* --spawn-gid <uid> <gid> <cwd> -- <executable> [args...] */
    if (geteuid() != 0 || argc < 7 || strcmp(argv[5], "--") != 0) return 2;
    uint32_t uid_v = 0, gid_v = 0;
    if (!parse_u32(argv[2], &uid_v) || !parse_u32(argv[3], &gid_v) ||
        uid_v == 0 || gid_v < MIN_REALM_GID || gid_v > MAX_REALM_GID) return 2;

    uid_t uid = (uid_t)uid_v;
    gid_t gid = (gid_t)gid_v;
    const char *cwd = argv[4];

    (void)setpgid(0, 0);
    int nullfd = open("/dev/null", O_RDWR);
    if (nullfd >= 0) {
        (void)dup2(nullfd, STDIN_FILENO);
        (void)dup2(nullfd, STDOUT_FILENO);
        (void)dup2(nullfd, STDERR_FILENO);
        if (nullfd > 2) close(nullfd);
    }
    close_extra_fds(-1);

    if (setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0) return 126;
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) return 126;
    if (chdir(cwd) != 0) return 126;
    umask(077);

    execv(argv[6], &argv[6]);
    return 127;
}

static int cmd_kill_gid(int argc, char **argv) {
    /* --kill-gid <gid> <0|SIGTERM|SIGKILL> */
    if (argc != 4) return 2;
    uint32_t gid_v = 0;
    if (!parse_u32(argv[2], &gid_v) || gid_v < MIN_REALM_GID || gid_v > MAX_REALM_GID) return 2;
    int sig = -1;
    if (!strcmp(argv[3], "0")) sig = 0;
    else if (!strcmp(argv[3], "SIGTERM")) sig = SIGTERM;
    else if (!strcmp(argv[3], "SIGKILL")) sig = SIGKILL;
    else return 2;

    int needed = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (needed <= 0) {
        printf("{\"count\":0}\n");
        return 0;
    }
    size_t cap = (size_t)needed + sizeof(pid_t) * 64;
    pid_t *pids = malloc(cap);
    if (!pids) return 1;
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, (int)cap);
    int matched = 0;
    pid_t self = getpid();
    if (bytes > 0) {
        size_t n = (size_t)bytes / sizeof(pid_t);
        for (size_t i = 0; i < n; i++) {
            pid_t pid = pids[i];
            if (pid <= 1 || pid == self) continue;
            struct proc_bsdinfo info;
            memset(&info, 0, sizeof(info));
            if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != (int)sizeof(info)) continue;
            if (info.pbi_gid == gid_v || info.pbi_rgid == gid_v || info.pbi_svgid == gid_v) {
                matched++;
                if (sig != 0) (void)kill(pid, sig);
            }
        }
    }
    free(pids);
    printf("{\"count\":%d}\n", matched);
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "--authorize")) return cmd_authorize(argv[2], argv[3]);
    if (argc == 4 && !strcmp(argv[1], "--run-helper")) return cmd_run_helper(argv[2], argv[3]);
    if (argc >= 6 && !strcmp(argv[1], "--open-utun")) return cmd_open_utun(argc, argv);
    if (argc >= 7 && !strcmp(argv[1], "--spawn-gid")) return cmd_spawn_gid(argc, argv);
    if (argc == 4 && !strcmp(argv[1], "--kill-gid")) return cmd_kill_gid(argc, argv);
    fprintf(stderr, "Usage: EnvaraTransparentPF --authorize|--open-utun|--spawn-gid|--kill-gid\n");
    return 2;
}

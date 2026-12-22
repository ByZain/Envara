/* Envara local verifier. No entitlements or Apple account required.
 * Inspect a real process identity, or a passed UNIX socket's signed NE peer.
 * This program never changes system preferences or signals another process. */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <libproc.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/proc_info.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

static int fail_reason(const char *reason) { printf("{\"verified\":false,\"reason\":\"%s\"}\n",reason);return 1; }
static int fail(void) { return fail_reason("NATIVE_IDENTITY_UNAVAILABLE"); }
static int peer_socket_failure(void) {
    switch(errno) {
        case ENOTCONN:return fail_reason("PEER_SOCKET_DISCONNECTED");
        case EBADF:return fail_reason("PEER_FD_UNAVAILABLE");
        case ENOTSOCK:return fail_reason("PEER_FD_NOT_SOCKET");
        case EPERM:case EACCES:return fail_reason("PEER_CREDENTIALS_DENIED");
        default:return fail_reason("PEER_SOCKET_CREDENTIAL_QUERY_FAILED");
    }
}
static int missing(pid_t pid) {
    /* ESRCH from proc_pidinfo is distinct from a permission/read failure. */
    printf("{\"verified\":true,\"pid\":%d,\"alive\":false,\"reason\":\"not-found\"}\n",pid);return 0;
}
static void json_string(const char *text) {
    putchar('"');
    for (const unsigned char *p=(const unsigned char *)text;*p;p++) {
        if (*p=='"' || *p=='\\') {putchar('\\');putchar(*p);}
        else if (*p<32) printf("\\u%04x",*p);
        else putchar(*p);
    }
    putchar('"');
}
static int identity(pid_t pid) {
    struct proc_bsdinfo info,after;char path[PROC_PIDPATHINFO_MAXSIZE];
    memset(&info,0,sizeof(info));memset(&after,0,sizeof(after));memset(path,0,sizeof(path));
    if(pid<2)return fail();
    errno=0;
    if(proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&info,sizeof(info))!=(int)sizeof(info))return errno==ESRCH?missing(pid):fail();
    if(info.pbi_pid!=(uint32_t)pid || !info.pbi_start_tvsec || proc_pidpath(pid,path,sizeof(path))<=0)return fail();
    errno=0;
    if(proc_pidinfo(pid,PROC_PIDTBSDINFO,0,&after,sizeof(after))!=(int)sizeof(after))return errno==ESRCH?missing(pid):fail();
    if(
       after.pbi_pid!=info.pbi_pid || after.pbi_uid!=info.pbi_uid ||
       after.pbi_start_tvsec!=info.pbi_start_tvsec || after.pbi_start_tvusec!=info.pbi_start_tvusec)return fail();
    printf("{\"verified\":true,\"alive\":true,\"pid\":%d,\"uid\":%u,\"parentPid\":%u,\"birth\":\"%llu:%06llu\",\"path\":",pid,info.pbi_uid,info.pbi_ppid,
           (unsigned long long)info.pbi_start_tvsec,(unsigned long long)info.pbi_start_tvusec);
    json_string(path);puts("}");return 0;
}
static int peer(void) {
    pid_t pid=0;uid_t uid;gid_t gid;socklen_t size=sizeof(pid);
    SecCodeRef code=NULL;SecRequirementRef requirement=NULL;CFDictionaryRef attrs=NULL,signing=NULL;
    CFNumberRef number=NULL;int ok=0;char hash[41]={0};const char *reason="PEER_SIGNATURE_UNAVAILABLE";
    /* Node passes the accepted socket as stdio fd 3, not a numeric pid claim. */
    if(getsockopt(3,SOL_LOCAL,LOCAL_PEERPID,&pid,&size)!=0)return peer_socket_failure();
    if(size!=sizeof(pid) || pid<2)return fail_reason("PEER_PID_INVALID");
    if(getpeereid(3,&uid,&gid)!=0)return peer_socket_failure();
    number=CFNumberCreate(NULL,kCFNumberIntType,&pid);
    if(!number)return fail_reason("PEER_NATIVE_ALLOCATION_FAILED");
    const void *keys[]={kSecGuestAttributePid};const void *values[]={number};
    attrs=CFDictionaryCreate(NULL,keys,values,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(!attrs){reason="PEER_NATIVE_ALLOCATION_FAILED";goto done;}
    if(SecCodeCopyGuestWithAttributes(NULL,attrs,kSecCSDefaultFlags,&code)!=errSecSuccess){reason="PEER_DYNAMIC_CODE_UNAVAILABLE";goto done;}
    if(SecRequirementCreateWithString(CFSTR("anchor apple generic and identifier \"org.mitmproxy.macos-redirector.network-extension\" and certificate leaf[subject.OU] = \"S8XHQB96PW\""),kSecCSDefaultFlags,&requirement)!=errSecSuccess){reason="PEER_REQUIREMENT_INVALID";goto done;}
    if(SecCodeCheckValidity(code,kSecCSStrictValidate,requirement)!=errSecSuccess){reason="PEER_SIGNATURE_REQUIREMENT_REJECTED";goto done;}
    if(SecCodeCopySigningInformation(code,kSecCSSigningInformation,&signing)!=errSecSuccess){reason="PEER_SIGNING_INFO_UNAVAILABLE";goto done;}
    CFDataRef unique=(CFDataRef)CFDictionaryGetValue(signing,kSecCodeInfoUnique);
    if(!unique || CFGetTypeID(unique)!=CFDataGetTypeID() || CFDataGetLength(unique)!=20){reason="PEER_CDHASH_UNAVAILABLE";goto done;}
    const UInt8 *bytes=CFDataGetBytePtr(unique);
    for(int i=0;i<20;i++)snprintf(hash+i*2,3,"%02x",bytes[i]);
    if(strcmp(hash,"5e5a926e18280c133fa34a172b57d6f788d90ea5") && strcmp(hash,"faaf3df7efb96c11c32900558890b86b33b6481e")){reason="PEER_CDHASH_MISMATCH";goto done;}
    ok=1;
done:
    if(signing)CFRelease(signing);if(requirement)CFRelease(requirement);if(code)CFRelease(code);if(attrs)CFRelease(attrs);if(number)CFRelease(number);
    if(!ok)return fail_reason(reason);
    printf("{\"verified\":true,\"pid\":%d,\"uid\":%u,\"teamIdentifier\":\"S8XHQB96PW\",\"identifier\":\"org.mitmproxy.macos-redirector.network-extension\",\"cdhash\":\"%s\"}\n",pid,uid,hash);
    return 0;
}
static int scan_pid_tcp(pid_t pid, uint16_t local_port, uint16_t remote_port) {
    int length = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (length <= 0 || length > 262144) return 0;
    size_t alloc = (size_t)length + sizeof(struct proc_fdinfo) * 32;
    struct proc_fdinfo *fds = calloc(1, alloc);
    if (!fds) return 0;
    int count = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)alloc);
    int matched = 0;
    if (count > 0 && count % (int)sizeof(*fds) == 0) {
        size_t total = (size_t)count / sizeof(*fds);
        for (size_t i = 0; i < total; i++) {
            if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo s;
            if (proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &s, sizeof(s)) != (int)sizeof(s)) continue;
            if (s.psi.soi_kind != SOCKINFO_TCP || s.psi.soi_family != AF_INET || s.psi.soi_protocol != IPPROTO_TCP) continue;
            struct in_sockinfo *in = &s.psi.soi_proto.pri_tcp.tcpsi_ini;
            if (ntohs((uint16_t)in->insi_lport) == local_port && ntohs((uint16_t)in->insi_fport) == remote_port &&
                in->insi_laddr.ina_46.i46a_addr4.s_addr == htonl(INADDR_LOOPBACK) &&
                in->insi_faddr.ina_46.i46a_addr4.s_addr == htonl(INADDR_LOOPBACK)) {
                matched = 1;
                break;
            }
        }
    }
    free(fds);
    return matched;
}
static int is_descendant_of(pid_t pid, pid_t root_pid, uid_t uid, uint64_t root_sec, uint64_t root_usec) {
    pid_t current = pid;
    for (int depth = 0; depth < 24 && current > 1; depth++) {
        struct proc_bsdinfo info;
        memset(&info, 0, sizeof(info));
        if (proc_pidinfo(current, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != (int)sizeof(info) ||
            info.pbi_pid != (uint32_t)current || info.pbi_uid != uid) return 0;
        if (current == root_pid) {
            return info.pbi_start_tvsec == root_sec && info.pbi_start_tvusec == root_usec;
        }
        if (info.pbi_start_tvsec < root_sec || (info.pbi_start_tvsec == root_sec && info.pbi_start_tvusec < root_usec)) return 0;
        if (info.pbi_ppid == (uint32_t)current) return 0;
        current = (pid_t)info.pbi_ppid;
    }
    return 0;
}
static pid_t find_family_tcp_owner(pid_t root_pid, uint16_t client_port, uint16_t front_port) {
    uid_t uid = getuid();
    struct proc_bsdinfo root_info;
    memset(&root_info, 0, sizeof(root_info));
    if (root_pid < 2 || proc_pidinfo(root_pid, PROC_PIDTBSDINFO, 0, &root_info, sizeof(root_info)) != (int)sizeof(root_info) ||
        root_info.pbi_pid != (uint32_t)root_pid || root_info.pbi_uid != uid || !root_info.pbi_start_tvsec) return 0;
    /* Fast path: scan only processes sharing root_pid's process group. */
    pid_t group_pids[1024];
    int group_bytes = proc_listpgrppids(root_pid, group_pids, (int)sizeof(group_pids));
    if (group_bytes > 0) {
        size_t count = (size_t)group_bytes / sizeof(pid_t);
        for (size_t i = 0; i < count; i++) {
            pid_t candidate = group_pids[i];
            if (candidate < 2) continue;
            if (scan_pid_tcp(candidate, client_port, front_port)) return candidate;
        }
    }
    /* Fallback: descendants that changed process group (e.g. setsid). */
    pid_t uid_pids[4096];
    int uid_bytes = proc_listpids(PROC_UID_ONLY, uid, uid_pids, (int)sizeof(uid_pids));
    if (uid_bytes > 0) {
        size_t count = (size_t)uid_bytes / sizeof(pid_t);
        for (size_t i = 0; i < count; i++) {
            pid_t candidate = uid_pids[i];
            if (candidate < 2) continue;
            if (!is_descendant_of(candidate, root_pid, uid, root_info.pbi_start_tvsec, root_info.pbi_start_tvusec)) continue;
            if (scan_pid_tcp(candidate, client_port, front_port)) return candidate;
        }
    }
    return 0;
}
static int parse_u32(const char *raw, uint32_t *out) {
    if (!raw || !*raw || raw[0] == '-') return 0;
    char *end = NULL; errno = 0;
    unsigned long value = strtoul(raw, &end, 10);
    if (errno || !end || *end || value > UINT32_MAX) return 0;
    *out = (uint32_t)value;
    return 1;
}
static int tcp_family_watch(pid_t root_pid, uint16_t front_port) {
    char line[64];
    while (fgets(line, sizeof(line), stdin)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
        uint32_t client_port = 0;
        if (!parse_u32(line, &client_port) || client_port < 1 || client_port > 65535) {
            printf("{\"verified\":false,\"reason\":\"INVALID_PORT\"}\n");
            fflush(stdout);
            continue;
        }
        pid_t owner = find_family_tcp_owner(root_pid, (uint16_t)client_port, front_port);
        if (owner > 0) printf("{\"verified\":true,\"pid\":%d}\n", owner);
        else printf("{\"verified\":false,\"reason\":\"PEER_NOT_IN_FAMILY\"}\n");
        fflush(stdout);
    }
    return 0;
}
int main(int argc,char **argv) {
    if(argc==2 && !strcmp(argv[1],"peer"))return peer();
    if(argc==3 && !strcmp(argv[1],"identity")) {
        char *end=NULL;errno=0;long value=strtol(argv[2],&end,10);
        if(errno || !end || *end || value<2 || value>INT32_MAX)return fail();
        return identity((pid_t)value);
    }
    if(argc==5 && !strcmp(argv[1],"tcp-family-check")) {
        uint32_t root_pid=0,client_port=0,front_port=0;
        if(!parse_u32(argv[2],&root_pid)||!parse_u32(argv[3],&client_port)||!parse_u32(argv[4],&front_port)||
           root_pid<2||root_pid>INT32_MAX||client_port<1||client_port>65535||front_port<1||front_port>65535)return fail_reason("INVALID_ARGUMENTS");
        pid_t owner=find_family_tcp_owner((pid_t)root_pid,(uint16_t)client_port,(uint16_t)front_port);
        if(owner>0){printf("{\"verified\":true,\"pid\":%d}\n",owner);return 0;}
        return fail_reason("PEER_NOT_IN_FAMILY");
    }
    if(argc==4 && !strcmp(argv[1],"tcp-family-watch")) {
        uint32_t root_pid=0,front_port=0;
        if(!parse_u32(argv[2],&root_pid)||!parse_u32(argv[3],&front_port)||
           root_pid<2||root_pid>INT32_MAX||front_port<1||front_port>65535)return fail_reason("INVALID_ARGUMENTS");
        return tcp_family_watch((pid_t)root_pid,(uint16_t)front_port);
    }
    return fail();
}

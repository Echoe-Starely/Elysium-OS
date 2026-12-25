/* Run the fixed QQ userspace on the router kernel. Only the supervisor is privileged. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "qq-native-seccomp.h"

#define APP_DATA "/mnt/elysium-data/applications/elysium.chat/qq-runtime"
#define INSTALLED APP_DATA "/native-r1206"
#define LOGIN_ADAPTER APP_DATA "/native-login-v7"
#define STAGE APP_DATA "/.native-stage/root"
#define CODE "/usr/lib/elysium-chat"
#define IPC "/var/run/elysium-chat"
#define DNS_DIR "/var/run/elysium-chat-state/resolver"
static const char *root;
static int browser;
static volatile sig_atomic_t init_pid;

static void die(const char *what) {
    perror(what);
    _exit(1);
}

static void guest_path(char dest[PATH_MAX], const char *path) {
    int n = snprintf(dest, PATH_MAX, "%s%s", root, path);
    if (n < 0 || n >= PATH_MAX) die("guest path");
}

static void directory(const char *path, mode_t mode) {
    struct stat st;
    if (mkdir(path, mode) && errno != EEXIST) die(path);
    if (lstat(path, &st) || !S_ISDIR(st.st_mode)) die(path);
}

/* A bind mount of /tmp/resolv.conf holds its old inode when netifd or dnsmasq
 * replaces the file. Publish complete snapshots into a dedicated read-only
 * directory instead. No other host /tmp or /etc entries are exposed. */
static int sync_resolver(void) {
    static char previous[65536];
    static size_t previous_length;
    static const char fallback[]="nameserver 127.0.0.1\nnameserver ::1\n";
    char next[sizeof(previous)];
    size_t count=0;
    int fd=open("/etc/resolv.conf",O_RDONLY|O_NONBLOCK|O_CLOEXEC);
    if (fd>=0) {
        struct stat st;
        if (!fstat(fd,&st) && S_ISREG(st.st_mode)) {
            ssize_t n;
            while (count<sizeof(next) && (n=read(fd,next+count,sizeof(next)-count))>0)
                count+=(size_t)n;
            if (count==sizeof(next) || n<0) count=0;
        }
        close(fd);
    }
    if (!count) {
        if (previous_length) return 0;
        memcpy(next,fallback,sizeof(fallback)-1);
        count=sizeof(fallback)-1;
    }
    if (count==previous_length && !memcmp(next,previous,count)) return 0;
    fd=open(DNS_DIR "/resolv.conf.new",O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int ok=write(fd,next,count)==(ssize_t)count && fchmod(fd,0644)==0;
    if (close(fd) || !ok || rename(DNS_DIR "/resolv.conf.new",DNS_DIR "/resolv.conf")) return -1;
    memcpy(previous,next,count);
    previous_length=count;
    return 0;
}

/* Destinations are fixed by this executable (never received from its argv). */
static void bind_guest(const char *source, const char *target, int readonly, int executable) {
    char dest[PATH_MAX];
    struct stat src, dst;
    if (stat(source, &src)) die(source);
    guest_path(dest, target);
    if (lstat(dest, &dst)) {
        if (errno != ENOENT) die(dest);
        if (S_ISDIR(src.st_mode)) directory(dest, 0755);
        else {
            int fd = open(dest, O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC, 0600);
            if (fd < 0 || close(fd)) die(dest);
        }
    } else if (S_ISLNK(dst.st_mode) || S_ISDIR(src.st_mode) != S_ISDIR(dst.st_mode))
        die("invalid bind destination");
    if (mount(source, dest, NULL, MS_BIND, NULL)) die(dest);
    unsigned long flags = MS_BIND|MS_REMOUNT|MS_NOSUID;
    if (!S_ISCHR(src.st_mode)) flags |= MS_NODEV;
    if (readonly) flags |= MS_RDONLY;
    if (!executable) flags |= MS_NOEXEC;
    if (mount(NULL, dest, NULL, flags, NULL)) die(dest);
}

static void fs_guest(const char *path, const char *type, unsigned long flags, const char *opts) {
    char dest[PATH_MAX];
    guest_path(dest, path);
    directory(dest, 0755);
    if (mount(type, dest, type, flags, opts)) die(dest);
}

static void enter_root(void) {
    if (!strcmp(root,STAGE)) {
        if (chroot(root) || chdir("/")) die("enter runtime installer");
        return;
    }
    /* Linux refuses CLONE_NEWUSER under a plain chroot. Make this the actual
     * root of the application's private mount namespace so Chromium can use
     * its own renderer sandbox with an unprivileged UID + no-new-privileges. */
    if (chdir(root) || syscall(SYS_pivot_root,".",".") ||
        umount2(".",MNT_DETACH) || chdir("/")) die("switch native application root");
}

static void protect_proc(void) {
    static const char *const readonly[] = {
        "/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"
    };
    static const char *const masked[] = {
        "/proc/acpi","/proc/asound","/proc/interrupts","/proc/kcore","/proc/keys",
        "/proc/latency_stats","/proc/sched_debug","/proc/scsi","/proc/timer_list",
        "/proc/timer_stats","/sys/firmware","/sys/devices/virtual/powercap"
    };
    char path[PATH_MAX];
    struct stat st;
    for (size_t i=0;i<sizeof(readonly)/sizeof(*readonly);i++) {
        guest_path(path,readonly[i]);
        if (!stat(path,&st)) bind_guest(path,readonly[i],1,0);
        else if (errno!=ENOENT) die(path);
    }
    for (size_t i=0;i<sizeof(masked)/sizeof(*masked);i++) {
        guest_path(path,masked[i]);
        if (stat(path,&st)) { if (errno==ENOENT) continue; die(path); }
        if (S_ISDIR(st.st_mode)) {
            if (mount("tmpfs",path,"tmpfs",MS_RDONLY|MS_NODEV|MS_NOEXEC|MS_NOSUID,
                      "mode=000,size=4096")) die(path);
        } else bind_guest("/dev/null",masked[i],1,0);
    }
}

static void limit_capabilities(int qq_supervisor) {
    unsigned mask = qq_supervisor ? (1U << CAP_CHOWN) | (1U << CAP_DAC_OVERRIDE) |
        (1U << CAP_FOWNER) | (1U << CAP_KILL) | (1U << CAP_SETGID) | (1U << CAP_SETUID) : 0;
    for (int cap=0; cap<64; cap++) {
        if (cap < 32 && ((1U << cap) & mask)) continue;
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) && errno != EINVAL) die("drop capability");
    }
    if (qq_supervisor) {
        struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
        struct __user_cap_data_struct caps[2] = {{.effective=mask,.permitted=mask},{0}};
        if (syscall(SYS_capset, &header, caps)) die("limit supervisor capabilities");
    }
}

static void filter_calls(void) {
    struct sock_fprog filter = browser
        ? (struct sock_fprog){sizeof(browser_policy)/sizeof(*browser_policy),browser_policy}
        : (struct sock_fprog){sizeof(qq_policy)/sizeof(*qq_policy),qq_policy};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter)) die("QQ syscall filter");
}

static void drop_user(uid_t uid, gid_t gid) {
    limit_capabilities(0);
    if (setgroups(0, NULL) || setgid(gid) || setuid(uid)) die("browser user");
    filter_calls();
}

static void enable_loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0);
    struct ifreq req = {0};
    strcpy(req.ifr_name,"lo");
    if (fd < 0 || ioctl(fd,SIOCGIFFLAGS,&req)) die("loopback flags");
    req.ifr_flags |= IFF_UP;
    if (ioctl(fd,SIOCSIFFLAGS,&req) || close(fd)) die("enable loopback");
}

#include "qq-native-browser.h"

static void start_role(const char *role) {
    int unpack = !strcmp(role, "unpack");
    int seal = !strcmp(role, "seal");
    int patch = !strcmp(role, "patch-login");
    root = unpack || seal ? STAGE : INSTALLED;
    struct stat st;
    if (lstat(root,&st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 022))
        die("untrusted QQ runtime");
    if (mount(root,root,NULL,MS_BIND,NULL) ||
        mount(NULL,root,NULL,MS_REMOUNT|MS_BIND|MS_NODEV|MS_NOSUID|
              ((unpack||seal) ? 0 : MS_RDONLY),NULL)) die("QQ executable mount");
    if (unpack) {
        char source[PATH_MAX];
        if (!realpath("/lib/ld-musl-x86_64.so.1",source)) die("OpenWrt loader");
        bind_guest(source,"/.bootstrap/ld-musl-x86_64.so.1",1,1);
        const char *gcc = access("/lib/libgcc_s.so.1",R_OK) == 0 ?
            "/lib/libgcc_s.so.1" : "/usr/lib/libgcc_s.so.1";
        bind_guest(gcc,"/.bootstrap/libgcc_s.so.1",1,1);
        bind_guest("/bin/busybox","/.bootstrap/busybox",1,1);
        enter_root();
        execl("/.bootstrap/ld-musl-x86_64.so.1","ld-musl","--library-path","/.bootstrap",
              "/.bootstrap/busybox","tar","-xzf","-",(char*)NULL);
        die("unpack verified runtime layer");
    }
    bind_guest(CODE,CODE,1,0);
    unsigned long tmpflags=MS_NOSUID|MS_NODEV|MS_NOEXEC;
    fs_guest("/tmp","tmpfs",tmpflags,browser ? "mode=1777,size=240m" : "mode=1777,size=192m");
    fs_guest("/run","tmpfs",tmpflags,"mode=755,size=4m");
    fs_guest("/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"mode=755,size=4m");
    const char *devices[]={"/dev/null","/dev/zero","/dev/full","/dev/random","/dev/urandom","/dev/tty"};
    for (size_t i=0;i<sizeof(devices)/sizeof(*devices);i++) bind_guest(devices[i],devices[i],0,0);
    fs_guest("/dev/shm","tmpfs",tmpflags,browser ? "mode=1777,size=128m" : "mode=1777,size=256m");
    /* Chromium writes uid_map/gid_map in its descendant user namespace.
     * Block host-wide controls separately; this proc exposes only app PIDs. */
    fs_guest("/proc","proc",((seal||patch)?MS_RDONLY:0)|tmpflags,NULL);
    fs_guest("/sys","sysfs",MS_RDONLY|tmpflags,NULL);
    if (!seal && !patch) protect_proc();
    char fdlink[PATH_MAX];
    guest_path(fdlink,"/dev/fd");
    if (symlink("/proc/self/fd",fdlink)) die("dev fd");
    if (seal) {
        enter_root();
        execl("/usr/bin/python3","python3","-IB",CODE "/qq-native.py","--install",(char*)NULL);
        die("prepare native QQ");
    }
    if (patch) {
        bind_guest(APP_DATA "/.native-login-stage","/run/elysium-login-stage",0,0);
        enter_root();
        execl("/usr/bin/python3","python3","-IB",CODE "/qq-native.py","--stage-login",(char*)NULL);
        die("stage signed login adapter");
    }
    if (browser) {
        enable_loopback();
        launch_browser(role);
    }
    if (sethostname("elysium-chat",12)) die("QQ hostname");
    struct rlimit pids={512,512};
    if (setrlimit(RLIMIT_NPROC,&pids)) die("QQ process limit");
    bind_guest(LOGIN_ADAPTER "/etc","/etc",1,0);
    bind_guest("/etc/hosts","/etc/hosts",1,0);
    bind_guest(DNS_DIR,"/run/elysium-resolver",1,0);
    bind_guest(LOGIN_ADAPTER "/napcat.mjs","/opt/elysium-qq-shell/napcat.mjs",1,0);
    fs_guest("/app","tmpfs",tmpflags,"mode=755,size=64m");
    guest_path(fdlink,"/app/.config"); directory(fdlink,0755);
    bind_guest(APP_DATA "/qq","/app/.config/QQ",0,0);
    bind_guest(APP_DATA "/messages","/data/elysium-native",0,0);
    bind_guest(APP_DATA "/secrets","/run/elysium-secrets",1,0);
    bind_guest("/var/run/elysium-chat-state/startup","/run/elysium-chat-startup",1,0);
    bind_guest(IPC,"/run/elysium-chat",0,0);
    enter_root();
    limit_capabilities(1);
    filter_calls();
    execl("/usr/bin/python3","python3","-IB",CODE "/qq-native.py",(char*)NULL);
    die("exec native QQ supervisor");
}

static void forward(int sig) {
    if (init_pid > 0) {
        kill(init_pid, sig==SIGALRM ? SIGKILL : sig);
        if (sig!=SIGALRM) alarm(17);
    }
}

int main(int argc, char **argv) {
    if (argc!=2 || getuid()!=0 || geteuid()!=0) return 2;
    const char *role=argv[1];
    browser=!strcmp(role,"browser") || !strcmp(role,"browser-install") || !strcmp(role,"browser-check");
    int install=!strcmp(role,"seal") || !strcmp(role,"unpack") || !strcmp(role,"patch-login");
    if (!browser && !install && strcmp(role,"qq")) return 2;
    struct sigaction sa={.sa_handler=forward};
    pid_t owner=getppid();
    int watch_dns=!strcmp(role,"qq");
    if (watch_dns) {
        directory(DNS_DIR,0755);
        if (chmod(DNS_DIR,0755) || sync_resolver()) die("initial QQ resolver");
    }
    sigset_t blocked,original,child_exit;
    sigemptyset(&child_exit); sigaddset(&child_exit,SIGCHLD);
    blocked=child_exit; sigaddset(&blocked,SIGTERM); sigaddset(&blocked,SIGINT);
    if (sigprocmask(SIG_BLOCK,&blocked,&original) || sigaction(SIGTERM,&sa,NULL) ||
        sigaction(SIGINT,&sa,NULL) || sigaction(SIGALRM,&sa,NULL)) die("supervisor signals");
    if (prctl(PR_SET_PDEATHSIG,SIGTERM) || getppid()!=owner) return 1;
    if (unshare(CLONE_NEWPID)) die("private application PIDs");
    pid_t pid=fork();
    if (pid<0) die("native application fork");
    if (!pid) {
        if (prctl(PR_SET_PDEATHSIG,SIGKILL) || sigprocmask(SIG_SETMASK,&original,NULL)) die("child signals");
        if (unshare(CLONE_NEWNS|CLONE_NEWIPC|CLONE_NEWUTS|((browser||install)?CLONE_NEWNET:0)) ||
            mount(NULL,"/",NULL,MS_REC|MS_PRIVATE,NULL)) die("private application mounts");
        start_role(role);
        return 1;
    }
    init_pid=pid;
    if (watch_dns) sigaddset(&original,SIGCHLD);
    if (sigprocmask(SIG_SETMASK,&original,NULL)) die("supervisor mask");
    int result;
    for (;;) {
        pid_t ended=waitpid(pid,&result,watch_dns?WNOHANG:0);
        if (ended==pid) break;
        if (ended<0 && errno!=EINTR) die("wait for native app");
        if (watch_dns && ended==0) {
            const struct timespec interval={.tv_sec=1};
            if (sigtimedwait(&child_exit,NULL,&interval)<0 && errno==EAGAIN)
                (void)sync_resolver();
        }
    }
    return WIFEXITED(result) ? WEXITSTATUS(result) : 128+WTERMSIG(result);
}

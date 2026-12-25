/* Browser roles of native-jail. Called with private mount, PID and network
 * namespaces. The only connection to the QQ worker is through Unix sockets. */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define BROWSER_APP "/mnt/elysium-data/applications/elysium.chat/"
#define BROWSER_ENGINE_DIR BROWSER_APP "qq-runtime/browser-install"
#define BROWSER_IPC "/var/run/elysium-chat"
#define BROWSER_CODE "/usr/lib/elysium-chat"
#define BROWSER_CGROUP "/sys/fs/cgroup/elysium-chat-browser"

static const char *browser_name(const char *variable, const char *prefix, const char *suffix) {
    const char *value = getenv(variable);
    size_t length = value ? strlen(value) : 0;
    size_t before = strlen(prefix), after = strlen(suffix);
    if (length <= before + after || length >= 128 || strncmp(value, prefix, before)
            || strcmp(value + length - after, suffix)) die("browser component name");
    for (size_t i = before; i < length - after; ++i) {
        unsigned char c = value[i];
        if (!(isalnum(c) || c == '-' || c == '.')) die("browser component name");
    }
    return value;
}

static void browser_join(char *out, size_t capacity, const char *directory, const char *name) {
    int n = snprintf(out, capacity, "%s/%s", directory, name);
    if (n < 0 || (size_t)n >= capacity) die("browser component path");
}

static void browser_cgroup_write(const char *path, const char *value) {
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 || write(fd, value, strlen(value)) != (ssize_t)strlen(value) || close(fd))
        die("browser cgroup");
}

static void launch_browser(const char *role) {
    const char *tree = getenv("ELYSIUM_BROWSER_TREE");
    if (!tree || strlen(tree) != 64 || strspn(tree, "0123456789abcdef") != 64)
        die("browser tree");
    char path[PATH_MAX], guest_tree[80];
    browser_join(guest_tree, sizeof(guest_tree), "/engine", tree);
    int run = strcmp(role, "browser") == 0;
    int install = strcmp(role, "browser-install") == 0;
    if (!run && !install && strcmp(role, "browser-check")) die("browser role");
    if (run) {
        const char *worker = browser_name("ELYSIUM_BROWSER_WORKER", "firefox-worker-linux-amd64-", "");
        browser_join(path, sizeof(path), BROWSER_APP "components", worker);
        bind_guest(path, "/usr/lib/elysium-browser/worker", 1, 1);
        browser_join(path, sizeof(path), BROWSER_ENGINE_DIR, tree);
        bind_guest(path, "/opt/elysium/firefox", 1, 1);
        bind_guest(BROWSER_IPC "/browser", "/run/elysium-browser", 0, 0);
        bind_guest(BROWSER_IPC "/browser-net", "/run/elysium-browser-net", 1, 0);
        bind_guest(BROWSER_APP "qq-runtime/social-browser-profiles", "/run/elysium-browser-profiles", 0, 0);
        if (mkdir(BROWSER_CGROUP, 0755) && errno != EEXIST) die("browser cgroup");
        if (access(BROWSER_CGROUP "/memory.max", F_OK) || access(BROWSER_CGROUP "/pids.max", F_OK))
            browser_cgroup_write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids");
        browser_cgroup_write(BROWSER_CGROUP "/memory.max", "805306368");
        browser_cgroup_write(BROWSER_CGROUP "/pids.max", "256");
        browser_cgroup_write(BROWSER_CGROUP "/cgroup.procs", "0");
    } else {
        bind_guest(BROWSER_ENGINE_DIR, "/engine", !install, 0);
        if (install) {
            const char *archive = browser_name("ELYSIUM_BROWSER_ENGINE", "firefox-", ".tar");
            browser_join(path, sizeof(path), BROWSER_APP "components", archive);
            bind_guest(path, "/browser.tar", 1, 0);
        }
    }
    enter_root();
    drop_user(run ? 10003 : 10004, run ? 10001 : 10004);
    const char *python = "/usr/bin/python3";
    if (run)
        execl(python, python, "-IB", BROWSER_CODE "/chat_browser_sidecar.py", (char *)NULL);
    else if (install)
        execl(python, python, "-IB", BROWSER_CODE "/chat_browser_payload.py", "install",
              "/browser.tar", BROWSER_CODE "/browser-component.json", "/engine", (char *)NULL);
    else
        execl(python, python, "-IB", BROWSER_CODE "/chat_browser_payload.py",
              "fingerprint", guest_tree, (char *)NULL);
    die("exec native browser");
}

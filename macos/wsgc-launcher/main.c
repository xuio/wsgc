// Stable macOS Developer-ID-signed launcher for `wsgc`.
//
// Keeps a fixed bundle identity (`io.github.xuio.wsgc`) as the TCC responsible
// parent process across Nix store rebuilds by spawning the current `wsgc`
// binary as a child process (`posix_spawn` + `waitpid`), forwarding signals
// and returning the child's exit code.

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static volatile sig_atomic_t g_child_pid = -1;

static void forward_signal(int sig) {
    pid_t pid = (pid_t)g_child_pid;
    if (pid > 0) {
        kill(pid, sig);
    }
}

static int is_safe_executable(const char *path) {
    if (!path || path[0] != '/') {
        return 0;
    }
    struct stat st;
    if (stat(path, &st) != 0) {
        return 0;
    }
    if (!S_ISREG(st.st_mode)) {
        return 0;
    }
    if ((st.st_mode & S_IWOTH) != 0) {
        return 0;
    }
    uid_t me = getuid();
    if (st.st_uid != 0 && st.st_uid != me) {
        return 0;
    }
    return access(path, X_OK) == 0;
}

static const char *resolve_wsgc_bin(char *buf, size_t buf_len) {
    const char *env_bin = getenv("WSGC_BIN");
    if (env_bin && env_bin[0] != '\0') {
        if (is_safe_executable(env_bin)) {
            return env_bin;
        }
        fprintf(stderr, "wsgc-launcher: WSGC_BIN '%s' is not a safe executable\n", env_bin);
        return NULL;
    }

    const char *nix_sw = "/run/current-system/sw/bin/wsgc";
    if (is_safe_executable(nix_sw)) {
        return nix_sw;
    }

    const char *home = getenv("HOME");
    if (home && home[0] == '/') {
        int n = snprintf(buf, buf_len, "%s/.local/bin/wsgc", home);
        if (n > 0 && (size_t)n < buf_len && is_safe_executable(buf)) {
            return buf;
        }
    }

    const char *hb = "/opt/homebrew/bin/wsgc";
    if (is_safe_executable(hb)) {
        return hb;
    }

    fprintf(stderr, "wsgc-launcher: unable to locate wsgc executable\n");
    return NULL;
}

int main(int argc, char *argv[]) {
    char fallback_buf[PATH_MAX];
    const char *bin = resolve_wsgc_bin(fallback_buf, sizeof(fallback_buf));
    if (!bin) {
        return 127;
    }

    // Default to daemon mode when launched non-interactively (e.g. launchd).
    if (!getenv("WSGC_DAEMON") && !isatty(STDIN_FILENO)) {
        setenv("WSGC_DAEMON", "1", 0);
    }

    char **child_argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!child_argv) {
        perror("wsgc-launcher: calloc");
        return 1;
    }
    child_argv[0] = (char *)bin;
    for (int i = 1; i < argc; i++) {
        child_argv[i] = argv[i];
    }
    child_argv[argc] = NULL;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    pid_t child = -1;
    int rc = posix_spawn(&child, bin, NULL, NULL, child_argv, environ);
    free(child_argv);
    if (rc != 0) {
        fprintf(stderr, "wsgc-launcher: posix_spawn(%s) failed: %s\n", bin, strerror(rc));
        return 126;
    }
    g_child_pid = child;

    int status = 0;
    while (waitpid(child, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        perror("wsgc-launcher: waitpid");
        return 1;
    }
    g_child_pid = -1;

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 1;
}

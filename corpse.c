/*
 * corpse.c — Kali Linux CLI launcher ('corpse') & XDG/Kali menu installer for C0rps3
 *
 * Build:
 *     gcc -O2 -Wall -Wextra -o corpse corpse.c
 *
 * Install system-wide (creates `corpse` command + Kali Applications menu entry):
 *     sudo ./corpse --install
 *
 * Install for current user only (no root required):
 *     ./corpse --install-user
 *
 * Uninstall:
 *     sudo ./corpse --uninstall
 *     ./corpse --uninstall-user
 *
 * Run after installation:
 *     corpse
 *     corpse --help
 *     corpse dns example.com
 */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define SYS_BIN_PATH      "/usr/local/bin/corpse"
#define SYS_DESKTOP_PATH  "/usr/share/applications/corpse.desktop"
#define SYS_CONF_PATH     "/etc/corpse.home"

static int file_exists(const char *path) {
    return path && access(path, F_OK) == 0;
}

static int file_executable(const char *path) {
    return path && access(path, X_OK) == 0;
}

static int has_main_py(const char *dir) {
    char buf[PATH_MAX];
    if (!dir || !dir[0]) return 0;
    int n = snprintf(buf, sizeof(buf), "%s/main.py", dir);
    if (n < 0 || (size_t)n >= sizeof(buf)) return 0;
    return access(buf, R_OK) == 0;
}

static int read_trimmed_line(const char *path, char *out, size_t out_sz) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(out, (int)out_sz, f)) {
        fclose(f);
        return 0;
    }
    fclose(f);
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r' || out[len - 1] == ' ')) {
        out[--len] = '\0';
    }
    return len > 0;
}

static int mkdir_p(const char *path, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len;
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) return -1;
    len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int copy_binary(const char *src, const char *dst, mode_t mode) {
    FILE *in = fopen(src, "rb");
    if (!in) {
        fprintf(stderr, "corpse: cannot open source binary '%s': %s\n", src, strerror(errno));
        return -1;
    }
    FILE *out = fopen(dst, "wb");
    if (!out) {
        fprintf(stderr, "corpse: cannot write '%s': %s\n", dst, strerror(errno));
        fclose(in);
        return -1;
    }

    char buf[16384];
    size_t nr;
    while ((nr = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, nr, out) != nr) {
            fprintf(stderr, "corpse: write failed on '%s': %s\n", dst, strerror(errno));
            fclose(in);
            fclose(out);
            return -1;
        }
    }
    fclose(in);
    if (fclose(out) != 0) {
        fprintf(stderr, "corpse: close failed on '%s': %s\n", dst, strerror(errno));
        return -1;
    }
    if (chmod(dst, mode) != 0) {
        fprintf(stderr, "corpse: chmod failed on '%s': %s\n", dst, strerror(errno));
        return -1;
    }
    return 0;
}

static int write_text_file(const char *path, const char *content, mode_t mode) {
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "corpse: cannot write '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (fputs(content, f) == EOF || fclose(f) != 0) {
        fprintf(stderr, "corpse: failed writing '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (chmod(path, mode) != 0) {
        fprintf(stderr, "corpse: chmod failed on '%s': %s\n", path, strerror(errno));
        return -1;
    }
    return 0;
}

static int resolve_corps3_home(char *out, size_t out_sz) {
    const char *env_home = getenv("CORPS3_HOME");
    if (has_main_py(env_home)) {
        snprintf(out, out_sz, "%s", env_home);
        return 1;
    }

#ifdef CORPS3_HOME
    if (has_main_py(CORPS3_HOME)) {
        snprintf(out, out_sz, "%s", CORPS3_HOME);
        return 1;
    }
#endif

    const char *home = getenv("HOME");
    char candidate[PATH_MAX];
    if (home && home[0]) {
        snprintf(candidate, sizeof(candidate), "%s/.config/corpse/home", home);
        if (read_trimmed_line(candidate, out, out_sz) && has_main_py(out)) {
            return 1;
        }
    }

    if (read_trimmed_line(SYS_CONF_PATH, out, out_sz) && has_main_py(out)) {
        return 1;
    }

    if (getcwd(candidate, sizeof(candidate)) != NULL && has_main_py(candidate)) {
        snprintf(out, out_sz, "%s", candidate);
        return 1;
    }

    if (has_main_py("/opt/C0rps3")) {
        snprintf(out, out_sz, "%s", "/opt/C0rps3");
        return 1;
    }

    return 0;
}

static int write_desktop_entry(const char *desktop_path, const char *exec_path) {
    char content[2048];
    int n = snprintf(
        content,
        sizeof(content),
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=C0rps3\n"
        "GenericName=OSINT Intelligence Tool\n"
        "Comment=Interactive OSINT Toolkit & Terminal GUI\n"
        "Exec=%s\n"
        "Icon=utilities-terminal\n"
        "Terminal=true\n"
        "Categories=01-info-gathering;Network;Security;\n"
        "Keywords=osint;recon;shodan;dns;whois;email;corpse;\n"
        "StartupNotify=false\n",
        exec_path
    );
    if (n < 0 || (size_t)n >= sizeof(content)) {
        fprintf(stderr, "corpse: desktop entry buffer overflow\n");
        return -1;
    }
    return write_text_file(desktop_path, content, 0644);
}

static void refresh_desktop_menu(const char *apps_dir) {
    char cmd[PATH_MAX + 128];
    snprintf(cmd, sizeof(cmd), "update-desktop-database '%s' >/dev/null 2>&1", apps_dir);
    int rc = system(cmd);
    (void)rc;
}

static int do_install(int user_mode, const char *explicit_dir) {
    if (!user_mode && geteuid() != 0) {
        fprintf(stderr, "corpse: system install requires root. Run:\n");
        fprintf(stderr, "  sudo ./corpse --install\n");
        fprintf(stderr, "Or install for current user only:\n");
        fprintf(stderr, "  ./corpse --install-user\n");
        return 1;
    }

    char project_dir[PATH_MAX];
    if (explicit_dir && explicit_dir[0]) {
        if (!realpath(explicit_dir, project_dir)) {
            fprintf(stderr, "corpse: invalid path '%s': %s\n", explicit_dir, strerror(errno));
            return 1;
        }
    } else if (!getcwd(project_dir, sizeof(project_dir))) {
        fprintf(stderr, "corpse: getcwd failed: %s\n", strerror(errno));
        return 1;
    }

    if (!has_main_py(project_dir)) {
        fprintf(stderr, "corpse: could not find main.py in '%s'.\n", project_dir);
        fprintf(stderr, "Run from inside the C0rps3 directory or pass --path /path/to/C0rps3\n");
        return 1;
    }

    char self_exe[PATH_MAX];
    ssize_t exe_len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (exe_len <= 0) {
        fprintf(stderr, "corpse: cannot resolve /proc/self/exe: %s\n", strerror(errno));
        return 1;
    }
    self_exe[exe_len] = '\0';

    char bin_dst[PATH_MAX + 32];
    char desktop_dst[PATH_MAX + 32];
    char apps_dir[PATH_MAX];
    char conf_dst[PATH_MAX + 32];

    if (user_mode) {
        const char *home = getenv("HOME");
        if (!home || !home[0]) {
            fprintf(stderr, "corpse: HOME is not set.\n");
            return 1;
        }
        char bin_dir[PATH_MAX];
        char conf_dir[PATH_MAX];
        snprintf(bin_dir, sizeof(bin_dir), "%s/.local/bin", home);
        snprintf(apps_dir, sizeof(apps_dir), "%s/.local/share/applications", home);
        snprintf(conf_dir, sizeof(conf_dir), "%s/.config/corpse", home);

        if (mkdir_p(bin_dir, 0755) != 0 || mkdir_p(apps_dir, 0755) != 0 || mkdir_p(conf_dir, 0755) != 0) {
            fprintf(stderr, "corpse: failed creating user install directories.\n");
            return 1;
        }
        snprintf(bin_dst, sizeof(bin_dst), "%s/corpse", bin_dir);
        snprintf(desktop_dst, sizeof(desktop_dst), "%s/corpse.desktop", apps_dir);
        snprintf(conf_dst, sizeof(conf_dst), "%s/home", conf_dir);
    } else {
        snprintf(bin_dst, sizeof(bin_dst), "%s", SYS_BIN_PATH);
        snprintf(apps_dir, sizeof(apps_dir), "%s", "/usr/share/applications");
        snprintf(desktop_dst, sizeof(desktop_dst), "%s", SYS_DESKTOP_PATH);
        snprintf(conf_dst, sizeof(conf_dst), "%s", SYS_CONF_PATH);
    }

    if (copy_binary(self_exe, bin_dst, 0755) != 0) return 1;

    char conf_line[PATH_MAX + 4];
    snprintf(conf_line, sizeof(conf_line), "%s\n", project_dir);
    if (write_text_file(conf_dst, conf_line, 0644) != 0) return 1;

    if (write_desktop_entry(desktop_dst, bin_dst) != 0) return 1;

    refresh_desktop_menu(apps_dir);

    printf("[+] Installed command : %s\n", bin_dst);
    printf("[+] Saved C0rps3 path : %s -> %s\n", conf_dst, project_dir);
    printf("[+] Created menu entry: %s (Category: 01-info-gathering)\n", desktop_dst);
    printf("[*] Launch anytime with 'corpse' or from Kali Applications -> 01 - Information Gathering -> C0rps3.\n");

    if (user_mode) {
        const char *path_env = getenv("PATH");
        if (!path_env || !strstr(path_env, ".local/bin")) {
            printf("[~] Note: ensure ~/.local/bin is in your PATH (export PATH=\"$HOME/.local/bin:$PATH\").\n");
        }
    }
    return 0;
}

static int do_uninstall(int user_mode) {
    if (!user_mode && geteuid() != 0) {
        fprintf(stderr, "corpse: system uninstall requires root (use sudo ./corpse --uninstall).\n");
        return 1;
    }

    if (user_mode) {
        const char *home = getenv("HOME");
        if (!home || !home[0]) return 1;
        char p[PATH_MAX];
        snprintf(p, sizeof(p), "%s/.local/bin/corpse", home);
        unlink(p);
        snprintf(p, sizeof(p), "%s/.local/share/applications/corpse.desktop", home);
        unlink(p);
        snprintf(p, sizeof(p), "%s/.config/corpse/home", home);
        unlink(p);
        snprintf(p, sizeof(p), "%s/.local/share/applications", home);
        refresh_desktop_menu(p);
        printf("[+] Uninstalled user-local corpse command and menu entry.\n");
    } else {
        unlink(SYS_BIN_PATH);
        unlink(SYS_DESKTOP_PATH);
        unlink(SYS_CONF_PATH);
        refresh_desktop_menu("/usr/share/applications");
        printf("[+] Uninstalled system corpse command and Kali menu entry.\n");
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc >= 2) {
        const char *explicit_dir = NULL;
        for (int i = 1; i + 1 < argc; i++) {
            if (strcmp(argv[i], "--path") == 0) {
                explicit_dir = argv[i + 1];
            }
        }
        if (strcmp(argv[1], "--install") == 0) {
            return do_install(0, explicit_dir);
        }
        if (strcmp(argv[1], "--install-user") == 0) {
            return do_install(1, explicit_dir);
        }
        if (strcmp(argv[1], "--uninstall") == 0) {
            return do_uninstall(0);
        }
        if (strcmp(argv[1], "--uninstall-user") == 0) {
            return do_uninstall(1);
        }
    }

    char project_dir[PATH_MAX];
    if (!resolve_corps3_home(project_dir, sizeof(project_dir))) {
        fprintf(stderr, "corpse: could not locate C0rps3 (main.py).\n");
        fprintf(stderr, "Run 'sudo ./corpse --install' from the C0rps3 directory or set CORPS3_HOME.\n");
        return 1;
    }

    char main_py[PATH_MAX + 16];
    snprintf(main_py, sizeof(main_py), "%s/main.py", project_dir);

    char venv_py3[PATH_MAX + 32];
    char venv_py[PATH_MAX + 32];
    const char *python_bin = "python3";
    snprintf(venv_py3, sizeof(venv_py3), "%s/.venv/bin/python3", project_dir);
    snprintf(venv_py, sizeof(venv_py), "%s/.venv/bin/python", project_dir);

    if (file_executable(venv_py3)) {
        python_bin = venv_py3;
    } else if (file_executable(venv_py)) {
        python_bin = venv_py;
    } else if (!file_exists(main_py)) {
        fprintf(stderr, "corpse: missing '%s'\n", main_py);
        return 1;
    }

    setenv("CORPS3_HOME", project_dir, 1);

    char **exec_argv = calloc((size_t)argc + 2, sizeof(char *));
    if (!exec_argv) {
        perror("corpse: calloc");
        return 1;
    }
    exec_argv[0] = (char *)python_bin;
    exec_argv[1] = main_py;
    for (int i = 1; i < argc; i++) {
        exec_argv[i + 1] = argv[i];
    }
    exec_argv[argc + 1] = NULL;

    execvp(python_bin, exec_argv);
    fprintf(stderr, "corpse: failed to launch '%s': %s\n", python_bin, strerror(errno));
    free(exec_argv);
    return 1;
}

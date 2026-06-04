#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <sys/wait.h>

#define MAX_PATH 1024
#define MAX_BUF  1280

void write_to_snapshot(int fd, const char *text) {
    write(fd, text, strlen(text));
}

const char *file_type(struct stat *sb) {
    switch (sb->st_mode & S_IFMT) {
        case S_IFREG:  return "regular file";
        case S_IFDIR:  return "directory";
        case S_IFLNK:  return "symlink";
        case S_IFIFO:  return "FIFO/pipe";
        case S_IFSOCK: return "socket";
        case S_IFBLK:  return "block device";
        case S_IFCHR:  return "char device";
        default:       return "unknown";
    }
}

int is_suspicious(const char *filepath) {
    const char *patterns[] = {
        "rm -rf",
        "/etc/passwd",
        "chmod 777",
        "wget http",
        "curl http",
        "base64 -d",
        "exec /bin/sh",
        "/dev/tcp",
        "nc -e",
        NULL
    };

    FILE *f = fopen(filepath, "r");
    if (!f) return 0;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; patterns[i] != NULL; i++) {
            if (strstr(line, patterns[i])) {
                fclose(f);
                return 1;
            }
        }
    }

    fclose(f);
    return 0;
}

void traverse_directory(const char *path, int fd) {
    DIR *dir = opendir(path);
    if (!dir) {
        perror("opendir");
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char full_path[MAX_PATH];
        snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);

        struct stat sb;
        if (lstat(full_path, &sb) == -1) {
            perror("lstat");
            continue;
        }

        char buf[MAX_BUF];
        write_to_snapshot(fd, "---\n");

        snprintf(buf, sizeof(buf), "Name: %s\n", entry->d_name);
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Path: %s\n", full_path);
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Type: %s\n", file_type(&sb));
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Size: %ld bytes\n", sb.st_size);
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Last accessed: %s", ctime(&sb.st_atime));
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Last modified: %s", ctime(&sb.st_mtime));
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Inode: %ld\n", sb.st_ino);
        write_to_snapshot(fd, buf);

        snprintf(buf, sizeof(buf), "Permissions: %o\n", sb.st_mode & 0777);
        write_to_snapshot(fd, buf);
        
        if (S_ISREG(sb.st_mode) && is_suspicious(full_path)) {
            write_to_snapshot(fd, "Status: SUSPICIOUS\n");
        } else {
            write_to_snapshot(fd, "Status: OK\n");
        }
        
        // recursion into subdirectories
        if (S_ISDIR(sb.st_mode) && strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
            traverse_directory(full_path, fd);
    }
}

    closedir(dir);
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <directory1> [directory2] ...\n", argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        char snapshot_name[MAX_PATH];
        snprintf(snapshot_name, sizeof(snapshot_name), "%s.snap", argv[i]);

        int fd = open(snapshot_name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd == -1) {
            perror("open");
            continue;
        }

        pid_t pid = fork();
        if (pid == 0) {
            // child process
            traverse_directory(argv[i], fd);
            close(fd);
            exit(0);
        } else if (pid > 0) {
            // parent waits
            wait(NULL);
            close(fd);
        } else {
            perror("fork");
        }
    }

    return 0;
}
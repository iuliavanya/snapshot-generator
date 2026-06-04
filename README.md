# Snapshot Generator

A C program that traverses one or more directories recursively and generates a snapshot file for each, capturing file metadata and detecting suspicious content using Linux system calls.

## Features
- Recursive directory traversal
- Captures file metadata: name, path, type, size, inode, permissions, timestamps
- Built-in malware detection — scans file content for suspicious patterns
- Marks suspicious files as `SUSPICIOUS` in the snapshot
- Each directory gets its own `.snap` file
- Uses `fork()` to process multiple directories in parallel

## Tech Stack
- Language: C
- OS: Linux
- System calls: `stat`, `opendir`, `readdir`, `fork`, `wait`, `open`, `write`

## How to Build
```bash
make
```

## How to Run
```bash
./snapshot <directory1> [directory2] ...
```

## Example
```bash
./snapshot my_folder
cat my_folder.snap
```

## Malware Detection
The snapshot will mark any file containing suspicious patterns as `SUSPICIOUS`:
- `rm -rf`, `chmod 777`
- `/etc/passwd`, `/dev/tcp`
- `wget http`, `curl http`
- `exec /bin/sh`, `nc -e`
- `base64 -d`
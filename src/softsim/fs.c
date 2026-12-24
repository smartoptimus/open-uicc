/*
 * SPDX-License-Identifier: CC-BY-SA-4.0
 *
 * Default port of the storage functions (include/open-uicc/softsim/fs.h) to a
 * POSIX file system. All functions are weak in fs.h, so an integrator can
 * replace any of them.
 */

#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <open-uicc/softsim/fs.h>
#include <open-uicc/softsim/storage.h> /* SS_STORAGE_PATH_MAX */

/* Referenced by storage.c (SS_DEFAULT_FILE_PORT) to pull this file out of the
 * storage library: the port functions themselves are weak references. */
const char ss_default_file_port[] = "posix";

ss_FILE ss_fopen(char *path, char *mode)
{
	return (ss_FILE)fopen(path, mode);
}

int ss_fclose(ss_FILE f)
{
	return fclose((FILE *)f);
}

size_t ss_fread(void *ptr, size_t size, size_t nmemb, ss_FILE f)
{
	return fread(ptr, size, nmemb, (FILE *)f);
}

size_t ss_fwrite(const void *ptr, size_t size, size_t count, ss_FILE f)
{
	return fwrite(ptr, size, count, (FILE *)f);
}

int ss_fseek(ss_FILE f, long offset, int whence)
{
	return fseek((FILE *)f, offset, whence);
}

int ss_file_size(const char *path)
{
	struct stat st;

	if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > INT32_MAX)
		return -1;
	return (int)st.st_size;
}

int ss_delete_file(const char *path)
{
	struct stat st;

	/* only regular files: a directory goes through ss_delete_dir() */
	if (lstat(path, &st) != 0 || S_ISDIR(st.st_mode))
		return -1;
	return unlink(path);
}

int ss_delete_dir(const char *path)
{
	char child[SS_STORAGE_PATH_MAX];
	struct dirent *entry;
	struct stat st;
	DIR *dir;
	int rc = 0;

	dir = opendir(path);
	if (!dir)
		return -1;
	while ((entry = readdir(dir)) != NULL) {
		int n;

		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
			continue;
		n = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
		if (n < 0 || (size_t)n >= sizeof(child) || lstat(child, &st) != 0) {
			rc = -1;
			continue;
		}
		if (S_ISDIR(st.st_mode) ? ss_delete_dir(child) : unlink(child))
			rc = -1;
	}
	closedir(dir);
	if (rmdir(path) != 0)
		rc = -1;
	return rc;
}

int ss_list_dir(const char *path, int (*fn)(const char *name, void *arg), void *arg)
{
	struct dirent *entry;
	DIR *dir = opendir(path);
	int rc = 0;

	if (!dir)
		return -1;
	while (rc == 0 && (entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
			continue;
		rc = fn(entry->d_name, arg);
	}
	closedir(dir);
	return 0;
}

int ss_access(const char *path, int amode)
{
	return access(path, amode);
}

int ss_create_dir(const char *path, uint32_t mode)
{
	return mkdir(path, (mode_t)mode);
}

int ss_truncate(const char *path, size_t len)
{
	if (len > (size_t)INT32_MAX)
		return -1;
	return truncate(path, (off_t)len);
}

#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int
directory_error(void)
{
    switch (GetLastError()) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return ENOENT;
    case ERROR_ACCESS_DENIED:
        return EACCES;
    default:
        return EIO;
    }
}

DIR *
opendir(const char *name)
{
    size_t length = strlen(name);
    if (length == 0 || length > MAX_PATH - 3) {
        errno = ENAMETOOLONG;
        return NULL;
    }

    char *pattern = malloc(length + 3);
    DIR *dir = malloc(sizeof(*dir));
    if (!pattern || !dir) {
        free(pattern);
        free(dir);
        errno = ENOMEM;
        return NULL;
    }

    memcpy(pattern, name, length);
    if (name[length - 1] != '/' && name[length - 1] != '\\')
        pattern[length++] = '\\';
    pattern[length++] = '*';
    pattern[length] = '\0';

    dir->handle = FindFirstFileA(pattern, &dir->data);
    free(pattern);
    if (dir->handle == INVALID_HANDLE_VALUE) {
        errno = directory_error();
        free(dir);
        return NULL;
    }
    dir->first = 1;
    return dir;
}

struct dirent *
readdir(DIR *dirp)
{
    if (dirp->first) {
        dirp->first = 0;
    } else if (!FindNextFileA(dirp->handle, &dirp->data)) {
        errno = GetLastError() == ERROR_NO_MORE_FILES ? 0 : directory_error();
        return NULL;
    }
    strcpy(dirp->entry.d_name, dirp->data.cFileName);
    return &dirp->entry;
}

int
closedir(DIR *dirp)
{
    BOOL ok = FindClose(dirp->handle);
    free(dirp);
    if (!ok) {
        errno = directory_error();
        return -1;
    }
    return 0;
}

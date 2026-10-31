/* Guest consumer regression; compile and run separately for i386 and x86_64
 * against the normal matched runtime. No host syscall model is substituted.
 * Example guest compiler arguments: -arch i386 -mmacosx-version-min=10.13
 * (replace i386 with x86_64 for the companion run).
 */
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int failures;
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL line %d: %s (errno=%d)\n", __LINE__, #condition, errno); \
        ++failures; \
    } \
} while (0)

int main(void)
{
    char directory[] = "/private/var/tmp/syscall-errors-XXXXXX";
    char path[256];
    struct stat sb;
    char byte = 0;
    int fd;
    const off_t offsets[] = { (off_t)UINT64_C(0xffffffff),
                              (off_t)UINT64_C(0x1ffffffff) };

    if (mkdtemp(directory) == NULL) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(path, sizeof(path), "%s/file", directory);
    errno = 0;
    fd = open(path, O_RDONLY);
    CHECK(fd == -1 && errno == ENOENT);
    if (fd >= 0)
        CHECK(close(fd) == 0);

    errno = 0;
    CHECK(fstat(-1, &sb) == -1 && errno == EBADF);
    errno = 0;
    CHECK(pread(-1, &byte, 1, 0) == -1 && errno == EBADF);
    errno = 0;
    CHECK(lseek(-1, 0, SEEK_SET) == (off_t)-1 && errno == EBADF);

    fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    if (fd >= 0) {
        CHECK(write(fd, "A", 1) == 1);
        CHECK(fstat(fd, &sb) == 0 && sb.st_size == 1);
        CHECK(pread(fd, &byte, 1, 0) == 1 && byte == 'A');
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
            CHECK(lseek(fd, offsets[i], SEEK_SET) == offsets[i]);
            CHECK(lseek(fd, 0, SEEK_CUR) == offsets[i]);
            CHECK(write(fd, "B", 1) == 1);
            CHECK(lseek(fd, -1, SEEK_CUR) == offsets[i]);
            CHECK(pread(fd, &byte, 1, offsets[i]) == 1 && byte == 'B');
            CHECK(fstat(fd, &sb) == 0 && sb.st_size == offsets[i] + 1);
        }
        CHECK(close(fd) == 0);
        CHECK(unlink(path) == 0);
    }
    CHECK(rmdir(directory) == 0);
    if (failures)
        return 1;
    puts("PASS syscall-errors: open/fstat/pread/lseek and sparse wide offsets");
    return 0;
}

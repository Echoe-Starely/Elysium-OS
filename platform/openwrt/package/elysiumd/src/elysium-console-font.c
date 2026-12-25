/* Set up the local tty1 dashboard's font and VT kernel-message destination. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <linux/kd.h>
#include <linux/tiocl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef GLYPH_FILE
#define GLYPH_FILE "/usr/share/elysium/terminal/glyphs.hex"
#endif

enum { FIRST_GLYPH = 256, FONT_SIZE = 512, ROWS = 16, STRIDE = 32 };

#include "elysium-console-latin.h"

static struct glyph {
    unsigned int unicode;
    unsigned char cells[2][ROWS];
} glyphs[(FONT_SIZE - FIRST_GLYPH) / 2];
static size_t glyph_count;

static bool read_glyphs(void)
{
    FILE *file = fopen(GLYPH_FILE, "r");
    if (!file)
        return false;

    char line[4 + 1 + ROWS * 4 + 2];
    unsigned int previous = 0;
    bool valid = true;
    const char *hex = "0123456789ABCDEF";
    while (fgets(line, sizeof(line), file)) {
        if (glyph_count == sizeof(glyphs) / sizeof(glyphs[0]) ||
            strlen(line) != sizeof(line) - 1 || line[4] != ':' ||
            line[sizeof(line) - 2] != '\n' || strspn(line, hex) != 4 ||
            strspn(line + 5, hex) != ROWS * 4) {
            valid = false;
            break;
        }
        struct glyph *glyph = &glyphs[glyph_count];
        sscanf(line, "%4x", &glyph->unicode);
        if (glyph->unicode <= previous || glyph->unicode < 0x800) {
            valid = false;
            break;
        }
        previous = glyph->unicode;
        for (size_t row = 0; row < ROWS; ++row)
            sscanf(line + 5 + row * 4, "%2hhx%2hhx", &glyph->cells[0][row], &glyph->cells[1][row]);
        ++glyph_count;
    }
    valid = valid && !ferror(file) && glyph_count != 0;
    fclose(file);
    return valid;
}

static bool update_cell(unsigned char *pixels, size_t slot, const unsigned char rows[ROWS])
{
    unsigned char *cell = pixels + slot * STRIDE;
    if (memcmp(cell, rows, ROWS) == 0)
        return false;
    memcpy(cell, rows, ROWS);
    return true;
}

static bool is_tty1(int fd)
{
    struct stat info;
    return fstat(fd, &info) == 0 && S_ISCHR(info.st_mode) &&
           major(info.st_rdev) == 4 && minor(info.st_rdev) == 1;
}

static bool route_kmsg(void)
{
    unsigned char current = TIOCL_GETKMSGREDIRECT;
    if (!is_tty1(STDOUT_FILENO) || ioctl(STDOUT_FILENO, TIOCLINUX, &current) < 0)
        return false;
    if (current > 1)
        return true;

    /* Opening an unused VT allocates its screen before printk writes there. */
    int target = open("/dev/tty12", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (target < 0)
        return false;
    unsigned char request[] = {TIOCL_SETKMSGREDIRECT, 12};
    bool success = ioctl(STDOUT_FILENO, TIOCLINUX, request) == 0;
    close(target);
    return success;
}

static bool load_font(void)
{
    int tty = STDOUT_FILENO;
    if (!is_tty1(tty))
        return false;

    /* GET uses a 32-row stride and can return a font up to 32 pixels wide. */
    static unsigned char pixels[FONT_SIZE * STRIDE * 4];
    struct console_font_op font = {
        .op = KD_FONT_OP_GET, .width = 32, .height = 32,
        .charcount = FONT_SIZE, .data = pixels,
    };
    if (ioctl(tty, KDFONTOP, &font) || font.width != 8 || font.height != ROWS ||
        (font.charcount != FIRST_GLYPH && font.charcount != FONT_SIZE))
        return false;

    bool changed = font.charcount != FONT_SIZE;
    for (size_t i = 0; i < sizeof(latin_glyphs) / sizeof(latin_glyphs[0]); ++i)
        changed |= update_cell(pixels, latin_glyphs[i].character, latin_glyphs[i].rows);
    for (size_t i = 0; i < glyph_count; ++i) {
        for (size_t half = 0; half < 2; ++half)
            changed |= update_cell(pixels, FIRST_GLYPH + i * 2 + half, glyphs[i].cells[half]);
    }
    if (!changed)
        return true;
    font.width = 8;
    font.height = ROWS;
    font.op = KD_FONT_OP_SET;
    font.charcount = FONT_SIZE;
    return ioctl(tty, KDFONTOP, &font) == 0;
}

static void print_cell(unsigned int index)
{
    unsigned int code = UNI_DIRECT_BASE + index;
    putchar(0xe0 | (code >> 12));
    putchar(0x80 | ((code >> 6) & 0x3f));
    putchar(0x80 | (code & 0x3f));
}

static bool encode_text(void)
{
    /* The dashboard uses BMP characters. ASCII and the middle dot pass through. */
    int byte;
    while ((byte = getchar()) != EOF) {
        if (byte < 0xe0 || byte > 0xef) {
            putchar(byte);
            continue;
        }
        int middle = getchar();
        int last = getchar();
        if (middle < 0x80 || middle > 0xbf || last < 0x80 || last > 0xbf)
            return false;
        unsigned int code = ((byte & 0x0f) << 12) | ((middle & 0x3f) << 6) | (last & 0x3f);
        size_t index = 0;
        while (index < glyph_count && glyphs[index].unicode < code)
            ++index;
        if (index == glyph_count || glyphs[index].unicode != code) {
            putchar('?');
            continue;
        }
        print_cell(FIRST_GLYPH + index * 2);
        print_cell(FIRST_GLYPH + index * 2 + 1);
    }
    return !ferror(stdin) && fflush(stdout) == 0;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 1;
    if (!strcmp(argv[1], "--route-kmsg"))
        return route_kmsg() ? 0 : 1;
    if (!read_glyphs())
        return 1;
    if (!strcmp(argv[1], "--load"))
        return load_font() ? 0 : 1;
    if (!strcmp(argv[1], "--encode"))
        return encode_text() ? 0 : 1;
    return 1;
}

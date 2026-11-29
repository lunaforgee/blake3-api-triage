#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef size_t usize;

static const u32 B3_IV[8] = {
    0x6A09E667u,0xBB67AE85u,0x3C6EF372u,0xA54FF53Au,
    0x510E527Fu,0x9B05688Cu,0x1F83D9ABu,0x5BE0CD19u
};
static const u8 B3_MSG[7][16] = {
    {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
    {2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8},
    {3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1},
    {10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6},
    {12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4},
    {9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7},
    {11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13}
};
#define ROTR(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define G(a,b,c,d,x,y) do{ \
    a=a+b+x; d=ROTR(d^a,16); c=c+d; b=ROTR(b^c,12); \
    a=a+b+y; d=ROTR(d^a,8);  c=c+d; b=ROTR(b^c,7);  }while(0)

static void b3_compress(u32 out[16], const u32 cv[8], const u32 blk[16],
                        u32 ctr, u32 blen, u32 flags) {
    u32 v[16], m[16];
    for (int i=0;i<8;i++) v[i]=cv[i];
    v[8]=B3_IV[0];v[9]=B3_IV[1];v[10]=B3_IV[2];v[11]=B3_IV[3];
    v[12]=ctr;v[13]=0;v[14]=blen;v[15]=flags;
    for (int i=0;i<16;i++) m[i]=blk[i];
    for (int r=0;r<7;r++){
        const u8* s=B3_MSG[r];
        G(v[0],v[4],v[8], v[12],m[s[0]], m[s[1]]);
        G(v[1],v[5],v[9], v[13],m[s[2]], m[s[3]]);
        G(v[2],v[6],v[10],v[14],m[s[4]], m[s[5]]);
        G(v[3],v[7],v[11],v[15],m[s[6]], m[s[7]]);
        G(v[0],v[5],v[10],v[15],m[s[8]], m[s[9]]);
        G(v[1],v[6],v[11],v[12],m[s[10]],m[s[11]]);
        G(v[2],v[7],v[8], v[13],m[s[12]],m[s[13]]);
        G(v[3],v[4],v[9], v[14],m[s[14]],m[s[15]]);
    }
    for (int i=0;i<8;i++){ out[i]=v[i]^v[i+8]; out[i+8]=v[i+8]^cv[i]; }
}

static const u32 B3_KEY[8] = {
    0x3A7F2C1Eu,0x9D4B8A6Fu,0x5E1C0B3Du,0x8F6A2E4Cu,
    0x1B9D7F5Au,0x4C2E8B6Du,0x7A5F3C1Eu,0x2D8B4F6Au
};

static u32 Blake3Hash(const char* name) {
    u8 blk[64]={0};
    usize len=0;
    while(len<64&&name[len]){ blk[len]=(u8)name[len]; len++; }
    u32 msg[16];
    for (int i=0;i<16;i++)
        msg[i]=(u32)blk[i*4]|((u32)blk[i*4+1]<<8)|
               ((u32)blk[i*4+2]<<16)|((u32)blk[i*4+3]<<24);
    u32 cv[8];
    for (int i=0;i<8;i++) cv[i]=B3_KEY[i];
    u32 flags=(1u<<4)|(1u<<0)|(1u<<1)|(1u<<3);
    u32 out[16];
    b3_compress(out,cv,msg,0,(u32)len,flags);
    return out[0];
}

struct candidate {
    const char *name;
    u32 hash;
    struct candidate *next;
};

static int load_dictionary(const char *path, struct candidate **tail)
{
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        perror(path);
        return 1;
    }

    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    size_t number = 0;
    int failed = 0;
    while ((length = getline(&line, &capacity, file)) >= 0) {
        ++number;
        while (length && (line[length - 1] == '\n' || line[length - 1] == '\r'))
            line[--length] = '\0';
        if (!length)
            continue;
        if (length > 64 || strspn(line, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                        "0123456789_.$?@-") != (size_t)length) {
            fprintf(stderr, "%s:%zu: expected a name of 1 to 64 ASCII characters\n",
                    path, number);
            failed = 1;
            break;
        }

        struct candidate *entry = malloc(sizeof *entry + (size_t)length + 1);
        if (entry == NULL) {
            perror("malloc");
            failed = 1;
            break;
        }
        char *name = (char *)(entry + 1);
        memcpy(name, line, (size_t)length + 1);
        *entry = (struct candidate){name, Blake3Hash(name), NULL};
        *tail = entry;
        tail = &entry->next;
    }
    if (!failed && !feof(file)) {
        perror(path);
        failed = 1;
    }
    free(line);
    fclose(file);
    return failed;
}

static int is_token(unsigned char c)
{
    return isalnum(c) || c == '_';
}

static void report_match(const struct candidate *entries, u32 value, size_t line,
                         size_t column, int json, const char *mnemonic)
{
    for (const struct candidate *entry = entries; entry; entry = entry->next) {
        if (value != entry->hash)
            continue;
        if (json) {
            printf("{\"line\":%zu,\"column\":%zu,\"hash\":\"0x%08" PRIX32
                   "\",\"candidate\":\"%s\"", line, column, value, entry->name);
            if (mnemonic)
                printf(",\"instruction\":\"%s\"", mnemonic);
            puts("}");
        } else {
            printf("%zu:%zu  0x%08" PRIX32 "  candidate: %s", line, column, value, entry->name);
            if (mnemonic)
                printf("  [%s]", mnemonic);
            putchar('\n');
        }
    }
}

static void scan_line(char *line, size_t number, const struct candidate *entries, int json)
{
    for (char *p = line; *p;) {
        if (*p == ';' || (*p == '/' && p[1] == '/'))
            break;
        if (!is_token((unsigned char)*p)) {
            ++p;
            continue;
        }
        char *start = p;
        while (is_token((unsigned char)*p))
            ++p;
        char *digits = start;
        char *end = p;
        if (end - digits >= 2 && digits[0] == '0' &&
            (digits[1] == 'x' || digits[1] == 'X')) {
            digits += 2;
        } else if (end[-1] == 'h' || end[-1] == 'H') {
            --end;
        } else {
            continue;
        }
        if (end - digits < 1 || end - digits > 8)
            continue;
        char *hex = digits;
        while (hex < end && isxdigit((unsigned char)*hex))
            ++hex;
        if (hex != end)
            continue;
        char saved = *end;
        *end = '\0';
        u32 value = (u32)strtoul(digits, NULL, 16);
        *end = saved;

        report_match(entries, value, number, (size_t)(start - line) + 1, json, NULL);
    }
}

static char *skip_spaces(char *p)
{
    while (isspace((unsigned char)*p))
        ++p;
    return p;
}

static char *x86_instruction(char *p)
{
    char *end = p;
    while (isxdigit((unsigned char)*end))
        ++end;
    if (end == p || *end != ':')
        return p;
    p = skip_spaces(end + 1);
    while (isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1]) &&
           isspace((unsigned char)p[2]))
        p = skip_spaces(p + 2);
    return p;
}

static void scan_x86(char *line, size_t number, const struct candidate *entries, int json)
{
    static const char *const mnemonics[] = {
        "mov", "movl", "movq", "movabs", "movabsq", "cmp", "cmpl", "cmpq",
        "test", "testl", "testq", "push", "pushl", "pushq",
        "and", "andl", "andq", "or", "orl", "orq", "xor", "xorl", "xorq",
        "add", "addl", "addq", "sub", "subl", "subq"
    };
    char *p = x86_instruction(skip_spaces(line));
    char mnemonic[16];
    size_t length = 0;
    while (isalnum((unsigned char)*p) && length < sizeof mnemonic - 1)
        mnemonic[length++] = (char)tolower((unsigned char)*p++);
    mnemonic[length] = '\0';
    if (!isspace((unsigned char)*p))
        return;
    size_t i = 0;
    while (i < sizeof mnemonics / sizeof *mnemonics && strcmp(mnemonic, mnemonics[i]))
        ++i;
    if (i == sizeof mnemonics / sizeof *mnemonics)
        return;

    int att = memchr(p, '%', strcspn(p, "#;/")) != NULL;
    int nesting = 0;
    for (char *start = p; ; ++p) {
        int comment = *p == '#' || *p == ';' || (*p == '/' && p[1] == '/');
        if (*p == '\0' || comment || (*p == ',' && nesting == 0)) {
            char *first = skip_spaces(start);
            char *last = p;
            while (last > first && isspace((unsigned char)last[-1]))
                --last;
            int dollar = first < last && *first == '$';
            first += dollar;
            if (first < last && (!att || dollar)) {
                char saved = *last;
                *last = '\0';
                int base = 10;
                char *digits = first + (*first == '-' || *first == '+');
                if (last - digits >= 2 && digits[0] == '0' &&
                    (digits[1] == 'x' || digits[1] == 'X'))
                    base = 16;
                char suffix = last[-1];
                if (last > digits && (suffix == 'h' || suffix == 'H')) {
                    base = 16;
                    last[-1] = '\0';
                }
                char *end;
                errno = 0;
                intmax_t value = strtoimax(first, &end, base);
                if (end != first && *end == '\0' && errno == 0 &&
                    value >= INT32_MIN && value <= UINT32_MAX)
                    report_match(entries, (u32)value, number, (size_t)(first - line) + 1,
                                 json, mnemonic);
                last[-1] = suffix;
                *last = saved;
            }
            if (*p == '\0' || comment)
                return;
            start = p + 1;
        } else if (*p == '[' || *p == '(') {
            ++nesting;
        } else if ((*p == ']' || *p == ')') && nesting > 0) {
            --nesting;
        }
    }
}

static int scan_file(const char *path, const struct candidate *entries, int json, int x86)
{
    FILE *input = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    if (input == NULL) {
        perror(path);
        return 1;
    }
    char *line = NULL;
    size_t capacity = 0;
    size_t number = 0;
    while (getline(&line, &capacity, input) >= 0) {
        ++number;
        if (x86)
            scan_x86(line, number, entries, json);
        else
            scan_line(line, number, entries, json);
    }
    int failed = !feof(input);
    if (failed)
        perror(path);
    free(line);
    if (input != stdin)
        fclose(input);
    return failed;
}

int main(int argc, char **argv)
{
    struct candidate builtins[] = {
        {"ntdll.dll", 0, &builtins[1]},
        {"NtAllocateVirtualMemory", 0, &builtins[2]},
        {"NtTerminateProcess", 0, NULL}
    };
    for (size_t i = 0; i < sizeof builtins / sizeof *builtins; ++i)
        builtins[i].hash = Blake3Hash(builtins[i].name);

    if (argc >= 3 && strcmp(argv[1], "--hash") == 0) {
        for (int i = 2; i < argc; ++i) {
            if (!argv[i][0] || strlen(argv[i]) > 64) {
                fputs("Hash input must contain 1 to 64 bytes.\n", stderr);
                return 2;
            }
            printf("0x%08" PRIX32 "  %s\n", Blake3Hash(argv[i]), argv[i]);
        }
        return fflush(stdout) == EOF;
    }

    int json = 0;
    int x86 = 0;
    int arg = 1;
    const char *dictionary = NULL;
    while (arg < argc) {
        if (strcmp(argv[arg], "--json") == 0) {
            json = 1;
        } else if (strcmp(argv[arg], "--x86") == 0) {
            x86 = 1;
        } else if (strcmp(argv[arg], "--dict") == 0 && arg + 1 < argc) {
            dictionary = argv[++arg];
        } else {
            break;
        }
        ++arg;
    }
    int list = arg + 1 == argc && strcmp(argv[arg], "--list") == 0;
    int help = arg + 1 == argc && strcmp(argv[arg], "--help") == 0;
    if (help || arg + 1 != argc || (!list && argv[arg][0] == '-' && argv[arg][1])) {
        fprintf(help ? stdout : stderr,
                "Usage: blake3-triage [--x86] [--json] [--dict NAMES] FILE|-\n"
                "       blake3-triage [--dict NAMES] --list\n"
                "       blake3-triage --hash NAME...\n");
        return help ? 0 : 2;
    }

    struct candidate *additional = NULL;
    int failed = dictionary && load_dictionary(dictionary, &additional);
    builtins[2].next = additional;
    if (!failed && list) {
        for (const struct candidate *entry = builtins; entry; entry = entry->next)
            printf("0x%08" PRIX32 "  %s\n", entry->hash, entry->name);
    } else if (!failed) {
        failed = scan_file(argv[arg], builtins, json, x86);
    }

    while (additional) {
        struct candidate *next = additional->next;
        free(additional);
        additional = next;
    }
    return (fflush(stdout) == EOF || failed) ? 1 : 0;
}

#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE
#include <stddef.h>
#include <time.h>
#include <stdio.h>
#include <string.h>

void
check_strptime_strftime(const char* in, const char* fmt)
{
    struct tm p_result = {0};
    char f_result[128] = {0};
    char* ret = NULL;
    size_t r = 0;

    printf("--------------------\n");
    printf("input: %s\n", in);
    printf("fmt:   %s\n", fmt);
    ret = strptime(in, fmt, &p_result);
    if (ret == NULL)
        printf("ret:   null!\n");
    else
        printf("ret:   %td\n", (ret - in));
    printf("tm:    s:%d m:%d h:%d d:%d m:%d y:%d dow:%d doy:%d dst:%d\n",
            p_result.tm_sec,
            p_result.tm_min,
            p_result.tm_hour,
            p_result.tm_mday,
            p_result.tm_mon,
            p_result.tm_year,
            p_result.tm_wday,
            p_result.tm_yday,
            p_result.tm_isdst);
    r = strftime(f_result, 128, fmt, &p_result);
    printf("out:   %s\n", f_result);
    printf("r:     %zu\n", r);
    if (strcmp(f_result, in) == 0)
        printf("equal!\n");
    else
        printf("unequal!\n");
}

int
main(void)
{
    const char* f1 = "%Y%m%d %H%M%S";
    const char* f2 = "%Y%m%d %H%M";
    const char* d = "20260810 1421";
    const char* e = "20260810 14";
    check_strptime_strftime(d, f1);
    check_strptime_strftime(d, f2);
    check_strptime_strftime(e, f1);
    check_strptime_strftime(e, f2);
    return 0;
}

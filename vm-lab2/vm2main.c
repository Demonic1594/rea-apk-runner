/* vm2 - runs the protected functions of the pack:  vm2 run NNNN [arg ...]   (arguments and the result are 64-bit integers) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "vm2.h"
#include "vm2main.h"
#include "vm2shards.h"

typedef void (*shard_fn)(const struct vm2_sample **out, unsigned *n);
static const shard_fn SHARDS[] = VM2_SHARDS;

int main(int argc, char **argv) {
    unsigned s, i, ns = 0, total = 0;
    const struct vm2_sample *all[512];
    unsigned count[512];
    int64_t args[8];
    int nargs = 0;
    const struct vm2_sample *found = NULL;
    if (argc >= 2 && !strcmp(argv[1], "list")) {
        for (s = 0; s < (unsigned)(sizeof SHARDS / sizeof SHARDS[0]); s++) {
            SHARDS[s](&all[ns], &count[ns]);
            for (i = 0; i < count[ns]; i++) printf("%s %d\n", all[ns][i].name, all[ns][i].arity);
            ns++;
        }
        return 0;
    }
    if (argc < 3 || strcmp(argv[1], "run")) {
        fprintf(stderr, "usage: %s run NNNN [arg ...] | %s list\n", argv[0], argv[0]);
        return 2;
    }
    for (s = 0; s < (unsigned)(sizeof SHARDS / sizeof SHARDS[0]); s++) {
        SHARDS[s](&all[ns], &count[ns]);
        for (i = 0; i < count[ns]; i++) {
            total++;
            if (!strcmp(all[ns][i].name, argv[2])) found = &all[ns][i];
        }
        ns++;
    }
    if (!found) {
        fprintf(stderr, "no function %s (1 to %d)\n", argv[2], total);
        return 2;
    }
    for (i = 3; i < (unsigned)argc && nargs < 8; i++) {
        errno = 0;
        args[nargs++] = (int64_t)strtoll(argv[i], NULL, 0);
    }
    if (nargs != found->arity) {
        fprintf(stderr, "%s takes %d argument(s), %d given\n", found->name, found->arity, nargs);
        return 2;
    }
    printf("%lld\n", (long long)found->fn(args, nargs));
    return 0;
}

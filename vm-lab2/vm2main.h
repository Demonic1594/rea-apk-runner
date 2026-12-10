#ifndef VM2MAIN_H
#define VM2MAIN_H
#include <stdint.h>
/* one protected function of the pack, as the tool lists it */
struct vm2_sample {
    const char *name;
    int arity;
    int64_t (*fn)(const int64_t *args, int n);
};
#endif

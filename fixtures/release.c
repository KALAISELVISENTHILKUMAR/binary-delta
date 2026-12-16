#include <stdio.h>

#ifndef BUILD_REV
#define BUILD_REV 1
#endif

static int shipping_quote(int subtotal) {
    return subtotal + (BUILD_REV == 1 ? 10 : 15);
}

int main(void) {
    printf("Example fixture revision %d has quote %d\n",
           BUILD_REV, shipping_quote(100));
    return 0;
}

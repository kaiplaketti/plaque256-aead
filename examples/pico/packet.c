/* One common call convention for the measured images. The caller
   supplies disjoint, aligned buffers. All tags are 16 bytes, detached. */
#include "packet.h"
#define API __attribute__((noinline, used, externally_visible))
#define ARGS p->iv, p->aad, p->an, p->src, p->n, p->dst, p->tag
#include "plaque256.h"
_Static_assert(sizeof(plaque256_ctx) == 104, "PLAQUE context");
API int init(packet *p) {
    return plaque256_init(p->ctx, p->key, 0);
}
API int seal(packet *p) {
    return plaque256_seal(p->ctx, ARGS);
}
API int open_msg(packet *p) {
    return plaque256_open(p->ctx, ARGS);
}
API int open_work(packet *p) {
    return plaque256_open_work(p->ctx, ARGS, p->work, p->capacity);
}
API int open_private(packet *p) {
    return plaque256_open_private(p->ctx, ARGS);
}

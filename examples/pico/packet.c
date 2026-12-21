/* One common call convention for the measured images. The caller
   supplies disjoint, aligned buffers. All tags are 16 bytes, detached. */
#include "packet.h"
#define API __attribute__((noinline, used, externally_visible))
#define ARGS p->iv, p->aad, p->an, p->src, p->n, p->dst, p->tag
#include "plaque256.h"
_Static_assert(sizeof(plaque256_ctx) == 40, "PLAQUE context");
API int init(packet *p) {
    return plaque256_init(p->ctx, p->key, 0);
}
API int seal(packet *p) {
    return plaque256_seal(p->ctx, ARGS);
}
API int open_msg(packet *p) {
    return plaque256_open(p->ctx, ARGS);
}
API int open_work_ready(packet *p) {
    if (!p->work)
        return -2;
    return plaque256_open_work(p->ctx, ARGS, p->work, p->capacity);
}
API int open_private_ready(packet *p) {
    if (!p->src || !p->dst || p->src == p->dst || !p->n)
        return -2;
    return plaque256_open_private(p->ctx, ARGS);
}
API int open_work(packet *p) {
    if (!p->work) {
        if (p->capacity)
            return -2;
        return open_msg(p);
    }
    return open_work_ready(p);
}
API int open_private(packet *p) {
    /* Empty and exact in-place packets use the default two-pass path.
       The measured harness supplies disjoint buffers, matching open. */
    if (!p->src || !p->dst || p->src == p->dst || !p->n)
        return open_msg(p);
    return open_private_ready(p);
}

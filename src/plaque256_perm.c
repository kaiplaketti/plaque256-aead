/* PLAQUE-256 / PLAKETTI-256, experiment 152 ADD/XOR. Portable C99, eight rounds.
 * Routing reads P(j,h) = (j+h,h+1) modulo 4. In four steps the row
 * increments sum to 4h+6, so P^4(j,h) = (j+2,h) and P^8 is identity.
 * Without moving the buffer, slot j starts pass two as logical row j+2.
 * Routing commutes with this row shift. For rounds r = 4..7, use
 * 65 + 4*r + ((j+2) % 4), starting with 83, 84, 81, 82. */
#include <stdint.h>
typedef uint32_t W;
static inline W lookup(W t, W x) {
    W m = x * 0x9E3779B9u;
    unsigned i = m >> 27;
    return ((t >> i) | (t << ((0u - i) & 31u)));
}
typedef struct { W t[4]; uint8_t k[16]; } Pass;
static const Pass passes[2] = {
    {{0x077cb531u, 0xfb98b520u, 0xa360ae4fu, 0x65a9f710u},
     {65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80}},
    {{0x98f95da0u, 0x72df5310u, 0xef89aca0u, 0x05193adfu},
     {83, 84, 81, 82, 87, 88, 85, 86, 91, 92, 89, 90, 95, 96, 93, 94}},
};

static W * four(W *second, W *state, const Pass *p) {
    W v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15;
    v12 = second[12];
    v13 = state[13];
    v15 = state[15];
    v12 ^= v15 ^ p->k[3]; /* 68.a */
    second[12] = v12;
    v13 += lookup(p->t[0], v12); /* 68.b */
    v14 = state[14];
    v14 ^= v13; /* 68.c */
    v15 ^= lookup(p->t[0], v14); /* 68.d */
    second[15] = v15;
    v8 = state[8];
    v11 = state[11];
    v8 ^= v11 ^ p->k[2]; /* 67.a */
    v13 ^= v8 ^ p->k[7]; /* 72.a */
    second[13] = v13;
    v9 = state[9];
    v9 += lookup(p->t[0], v8); /* 67.b */
    second[8] = v8;
    v10 = second[10];
    v4 = state[4];
    v7 = second[7];
    v10 ^= v9; /* 67.c */
    second[10] = v10;
    v4 ^= v7 ^ p->k[1]; /* 66.a */
    v9 ^= v4 ^ p->k[6]; /* 71.a */
    second[9] = v9;
    second[4] = v4;
    v14 += lookup(p->t[1], v9); /* 71.b */
    second[7] = v14;
    v5 = state[5];
    v5 += lookup(p->t[0], v4); /* 66.b */
    v6 = state[6];
    v6 ^= v5; /* 66.c */
    v7 ^= lookup(p->t[0], v6); /* 66.d */
    state[14] = v7;
    v1 = second[1];
    v0 = state[0];
    v3 = state[3];
    v0 ^= v3 ^ p->k[0]; /* 65.a */
    v5 ^= v0 ^ p->k[5]; /* 70.a */
    second[3] = v5;
    v1 += lookup(p->t[0], v0); /* 65.b */
    second[0] = v0;
    v2 = second[2];
    v2 ^= v1; /* 65.c */
    v12 = state[12];
    v1 ^= v12 ^ p->k[4]; /* 69.a */
    second[2] = v1;
    v6 += lookup(p->t[1], v1); /* 69.b */
    state[6] = v6;
    v7 = second[14];
    v3 ^= lookup(p->t[0], v2); /* 65.d */
    v13 = state[13];
    v2 += lookup(p->t[1], v13); /* 72.b */
    v7 ^= v2; /* 72.c */
    v9 = state[9];
    v2 ^= v9 ^ p->k[11]; /* 76.a */
    state[1] = v2;
    v8 = state[8];
    v8 ^= lookup(p->t[1], v7); /* 72.d */
    second[8] = v8;
    v14 = second[7];
    v4 = state[4];
    v3 ^= v14; /* 71.c */
    v4 ^= lookup(p->t[1], v3); /* 71.d */
    second[4] = v4;
    v5 = state[3];
    v14 ^= v5 ^ p->k[10]; /* 75.a */
    second[14] = v14;
    v7 += lookup(p->t[2], v14); /* 75.b */
    second[7] = v7;
    v10 = second[10];
    v11 = state[11];
    v11 ^= lookup(p->t[0], v10); /* 67.d */
    v10 += lookup(p->t[1], v5); /* 70.b */
    v15 = second[15];
    v15 ^= v10; /* 70.c */
    v6 = state[6];
    v11 ^= v6; /* 69.c */
    v1 = state[2];
    v13 = state[13];
    v6 ^= v13 ^ p->k[8]; /* 73.a */
    second[6] = v6;
    v10 ^= v1 ^ p->k[9]; /* 74.a */
    second[10] = v10;
    v12 = second[12];
    v12 ^= lookup(p->t[1], v11); /* 69.d */
    v2 = state[1];
    v11 += lookup(p->t[2], v2); /* 76.b */
    v7 = state[7];
    v12 ^= v7; /* 75.c */
    state[12] = v12;
    v0 = second[0];
    v0 ^= lookup(p->t[1], v15); /* 70.d */
    v0 ^= v11; /* 76.c */
    v14 = state[14];
    v11 ^= v14 ^ p->k[15]; /* 80.a */
    second[11] = v11;
    v9 = second[9];
    v9 ^= lookup(p->t[2], v0); /* 76.d */
    v2 = state[1];
    v10 = second[10];
    v7 ^= v10 ^ p->k[14]; /* 79.a */
    v0 += lookup(p->t[3], v7); /* 79.b */
    state[7] = v7;
    v6 = state[6];
    v15 += lookup(p->t[2], v6); /* 73.b */
    v4 = state[4];
    second[0] = v0;
    v4 ^= v15; /* 73.c */
    v15 ^= v2 ^ p->k[12]; /* 77.a */
    second[15] = v15;
    v13 = state[13];
    v13 ^= lookup(p->t[2], v4); /* 73.d */
    v11 = state[11];
    v13 ^= v0; /* 79.c */
    v4 += lookup(p->t[3], v11); /* 80.b */
    state[13] = v13;
    v10 = state[10];
    v3 += lookup(p->t[2], v10); /* 74.b */
    v10 ^= lookup(p->t[3], v13); /* 79.d */
    second[10] = v10;
    second[4] = v4;
    v8 = second[8];
    v8 ^= v3; /* 74.c */
    v6 = state[6];
    v3 ^= v6 ^ p->k[13]; /* 78.a */
    v1 = state[2];
    v1 ^= lookup(p->t[2], v8); /* 74.d */
    v1 ^= v4; /* 80.c */
    v12 = state[12];
    v5 = state[3];
    v5 ^= lookup(p->t[2], v12); /* 75.d */
    v15 = state[15];
    v8 += lookup(p->t[3], v15); /* 77.b */
    v5 ^= v8; /* 77.c */
    second[5] = v5;
    v14 = state[14];
    second[8] = v8;
    v2 = state[1];
    v2 ^= lookup(p->t[3], v5); /* 77.d */
    second[2] = v2;
    v12 += lookup(p->t[3], v3); /* 78.b */
    v9 ^= v12; /* 78.c */
    second[3] = v3;
    v14 ^= lookup(p->t[3], v1); /* 80.d */
    v6 = second[6];
    v6 ^= lookup(p->t[3], v9); /* 78.d */
    second[6] = v6;
    second[9] = v9;
    second[12] = v12;
    second[14] = v14;
    second[1] = v1;
    return second;
}

void map119(W state[16]) {
    state = four(state, state, &passes[0]);
    four(state, state, &passes[1]);
}

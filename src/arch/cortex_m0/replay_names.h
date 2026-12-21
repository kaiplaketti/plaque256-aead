/* SPDX-License-Identifier: MIT */
#ifdef PLAQUE256_CTX_REPLAY
#define plaque256_init plaque256_r_init
#define plaque256_forget plaque256_r_forget
#define plaque256_seal plaque256_r_seal
#define plaque256_open plaque256_r_open
#define plaque256_open_private plaque256_r_open_private
#define plaque256_open_work plaque256_r_open_work
#define plaque256_open_take plaque256_r_open_take
#endif

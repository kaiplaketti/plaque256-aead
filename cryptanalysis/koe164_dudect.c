/* dudect-style timing leakage test: Welch t, fixed vs random secret class. */
#include "plaque256.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <x86intrin.h>
static uint64_t rng=0x9e3779b97f4a7c15ULL;
static uint8_t rnd(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng>>32;}
static void fill(uint8_t*p,unsigned n){for(unsigned i=0;i<n;i++)p[i]=rnd();}
static uint8_t key0[32],key1[32],keyr[32],tag_scratch[32],iv[12],ad[16],pt0[1024],pt1[1024],ct0[1024],ct1[1024],out[1024],tag0[32],tag1[32]; /* 32-byte tag since v0.3 */
static plaque256_ctx ctx;
static volatile unsigned sink;
#define BATCH 200
#define SAMPLES 5000 /* 5000 batches x 200 = 1e6 ops per class (Koe 164 N=1e6) */
static double times[2][SAMPLES];
static double welch(int crop){
    double m[2]={0,0},v[2]={0,0};int cnt[2]={0,0};
    /* simple crop: drop top/bottom 1% per class by threshold approx via sorting copy */
    static double sorted[2][SAMPLES];
    memcpy(sorted,times,sizeof times);
    for(int c=0;c<2;c++){
        int cmp(const void*a,const void*b){double d=*(double*)a-*(double*)b;return d<0?-1:d>0;}
        qsort(sorted[c],SAMPLES,sizeof(double),cmp);
    }
    double lo[2],hi[2];
    for(int c=0;c<2;c++){lo[c]=sorted[c][SAMPLES/100];hi[c]=sorted[c][SAMPLES-SAMPLES/100-1];}
    for(int c=0;c<2;c++)for(int i=0;i<SAMPLES;i++){
        double x=times[c][i];
        if(crop&&(x<lo[c]||x>hi[c]))continue;
        cnt[c]++;double d=x-m[c];m[c]+=d/cnt[c];v[c]+=d*(x-m[c]);
    }
    double s0=v[0]/(cnt[0]-1),s1=v[1]/(cnt[1]-1);
    double t=(m[0]-m[1])/sqrt(s0/cnt[0]+s1/cnt[1]);
    printf("  mean0=%.1f mean1=%.1f cycles/batch diff=%.2f t=%.2f t_cropped_next\n",m[0],m[1],m[0]-m[1],t);
    return t;
}
static void run(const char*name,int mode,unsigned n){
    /* mode 0 seal fixed/random key+pt; 1 open valid fixed/random; 2 open invalid tag byte0 vs byte15 */
    for(int i=0;i<2000;i++){ /* warmup */
        plaque256_init(&ctx,key0,0);
        plaque256_seal(&ctx,iv,ad,16,pt0,n,out,tag0);
    }
    int idx[2]={0,0};
    for(int s=0;s<SAMPLES*2;s++){
        int cls=rnd()&1;
        if(idx[cls]>=SAMPLES)cls^=1;
        if(mode==0&&cls)fill(keyr,32),fill(pt1,n);
        unsigned aux;
        uint64_t a=__rdtscp(&aux);
        for(int b=0;b<BATCH;b++){
            if(mode==0){
                plaque256_init(&ctx,cls?keyr:key0,0);
                sink+=plaque256_seal(&ctx,iv,ad,16,cls?pt1:pt0,n,out,tag_scratch);
            }else if(mode==1){
                plaque256_init(&ctx,cls?key1:key0,0);
                sink+=plaque256_open(&ctx,iv,ad,16,cls?ct1:ct0,n,out,cls?tag1:tag0);
            }else{
                uint8_t bad[32];memcpy(bad,tag0,32);bad[cls?15:0]^=1;
                plaque256_init(&ctx,key0,0);
                sink+=plaque256_open(&ctx,iv,ad,16,ct0,n,out,bad);
            }
        }
        uint64_t d=__rdtscp(&aux)-a;
        times[cls][idx[cls]++]=(double)d;
    }
    printf("%s n=%u batch=%d samples/class=%d\n",name,n,BATCH,SAMPLES);
    double t=welch(0);(void)t;
    /* cropped t printed by second call with crop=1 (mean line repeats) */
    printf("  cropped: ");welch(1);
}
int main(void){
    fill(key0,32);fill(key1,32);fill(iv,12);fill(ad,16);fill(pt0,1024);fill(pt1,1024);
    for(unsigned n=64;n<=1024;n*=16){
        plaque256_init(&ctx,key0,0);plaque256_seal(&ctx,iv,ad,16,pt0,n,ct0,tag0);
        plaque256_init(&ctx,key1,0);plaque256_seal(&ctx,iv,ad,16,pt1,n,ct1,tag1);
        run("seal fixed-vs-random key/pt",0,n);
        plaque256_init(&ctx,key0,0);plaque256_seal(&ctx,iv,ad,16,pt0,n,ct0,tag0);
        plaque256_init(&ctx,key1,0);plaque256_seal(&ctx,iv,ad,16,pt1,n,ct1,tag1);
        run("open valid fixed-vs-random",1,n);
        run("open invalid tag byte0-vs-byte15",2,n);
    }
    printf("sink=%u\n",sink);
    return 0;
}

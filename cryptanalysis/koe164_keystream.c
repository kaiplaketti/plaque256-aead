/* PLAQUE-256 keystream in counter mode for PractRand.
   Mode aead: fixed key, nonce = LE64 counter || 0000, AAD empty,
              plaintext zeros, 1024-byte packets, ciphertext to stdout.
   Mode aead12: like aead but extra_safe (12 rounds).
   Mode perm: map119 state = counter in word0, fixed constants elsewhere,
              64-byte output per counter value. */
#include "plaque256.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern void map119(uint32_t state[16], unsigned rounds);
int main(int argc,char**argv){
    const char*mode=argc>1?argv[1]:"aead";
    uint64_t total=argc>2?strtoull(argv[2],0,10):(1ULL<<30);
    static uint8_t zeros[1024],out[1024],tag[16];
    uint8_t key[32];for(int i=0;i<32;i++)key[i]=i*13+7;
    plaque256_ctx ctx;
    uint64_t done=0,counter=0;
    setvbuf(stdout,0,_IOFBF,1<<20);
    while(done<total){
        if(!strncmp(mode,"perm",4)){
            uint32_t st[16];
            for(int i=0;i<16;i++)st[i]=0x9e3779b9u*(i+1)+0x1234567u;
            st[0]=(uint32_t)counter;st[1]=(uint32_t)(counter>>32);
            if(!strcmp(mode,"permw8")){st[0]=0x01234567u;st[8]=(uint32_t)counter;}
            if(!strcmp(mode,"permzero")){for(int i=0;i<16;i++)st[i]=0;st[0]=(uint32_t)counter;}
            if(!strcmp(mode,"permspread")){uint64_t z=counter+0x9e3779b97f4a7c15ULL;for(int i=0;i<16;i++){z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;st[i]=(uint32_t)(z^(z>>31));}}
            unsigned rounds=!strcmp(mode,"perm12")?12:8;
            map119(st,rounds);
            unsigned outn=!strcmp(mode,"perm32")?32:64;
            unsigned chunk=total-done<outn?total-done:outn;
            fwrite(st,1,chunk,stdout);done+=chunk;
        }else{
            uint8_t iv[12]={0};
            for(int i=0;i<8;i++)iv[i]=(counter>>(8*i))&255;
            if(!strcmp(mode,"aead12")){if(plaque256_init_extra_safe(&ctx,key,0))return 1;}else{plaque256_init(&ctx,key,0);}
            if(plaque256_seal(&ctx,iv,0,0,zeros,1024,out,tag))return 1;
            unsigned chunk=total-done<1024?total-done:1024;
            fwrite(out,1,chunk,stdout);done+=chunk;
        }
        counter++;
    }
    fflush(stdout);
    return 0;
}

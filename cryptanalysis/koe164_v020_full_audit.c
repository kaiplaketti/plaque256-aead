/* Koe 164: full audit of final v0.2.0 V2_C countdown permutation.
 * Calls src/plaque256_perm.c map119(state, rounds) directly.
 * Inverse (for boomerang) is implemented here and verified by round-trip.
 * Build: gcc -O3 -march=native -fopenmp koe164_v020_full_audit.c ../src/plaque256_perm.c -lm
 * Subcommands:
 *   selftest
 *   bench rounds N
 *   boomerang rounds delta_hex N chunk
 *   diffusion rounds N chunk
 *   sac rounds bases
 *   integral rounds d cubes [high]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#ifdef _OPENMP
#include <omp.h>
#else
static double omp_get_wtime(void){return 0;}
static int omp_get_thread_num(void){return 0;}
#endif
typedef uint32_t W;
void map119(W s[16], unsigned rounds);

static const W T_TAB[8]={0x077cb531u,0xfb98b520u,0xa360ae4fu,0x65a9f710u,
                         0x98f95da0u,0x72df5310u,0xef89aca0u,0x05193adfu};
static W ror32(W v,unsigned i){return (v>>i)|(v<<((0u-i)&31u));}
/* Inverse of map119(s,rounds): rounds r=0..rounds-1, undo routing then rows. */
static void map119_inv(W s[16],unsigned rounds){
  for(unsigned r=0;r<rounds;r++){
    W t;
    /* inverse routing: reverse the two forward 8-cycles */
    t=s[0];s[0]=s[7];s[7]=s[14];s[14]=s[9];s[9]=s[8];s[8]=s[15];s[15]=s[6];s[6]=s[1];s[1]=t;
    t=s[2];s[2]=s[13];s[13]=s[12];s[12]=s[3];s[3]=s[10];s[10]=s[5];s[5]=s[4];s[4]=s[11];s[11]=t;
    for(int j=0;j<4;j++){
      W *p=s+4*j;
      W rc=(W)(65+4*(int)r+j);
      W k=T_TAB[r&7]+0x9E3779B9u*rc;
      W ap=p[0],bp=p[1],cp=p[2],dp=p[3];
      W d=dp^ror32(k+cp+ap,((cp^rc)*0x9E3779B9u)>>27);
      W c=cp^bp;
      W b=bp-ror32(k+ap+d,((ap^rc)*0x9E3779B9u)>>27);
      W a=ap^d^rc;
      p[0]=a;p[1]=b;p[2]=c;p[3]=d;
    }
  }
}
static uint64_t splitmix64(uint64_t *x){
  uint64_t z=(*x+=0x9E3779B97F4A7C15ULL);
  z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL;
  z=(z^(z>>27))*0x94D049BB133111EBULL;
  return z^(z>>31);
}
static int selftest(void){
  uint64_t seed=0x123456789abcdefULL;
  for(unsigned rounds=1;rounds<=12;rounds++)
    for(int trial=0;trial<2000;trial++){
      W s[16],orig[16];
      for(int i=0;i<16;i++)s[i]=orig[i]=(W)splitmix64(&seed);
      map119(s,rounds);map119_inv(s,rounds);
      if(memcmp(s,orig,sizeof s)){printf("FAIL roundtrip rounds=%u trial=%d\n",rounds,trial);return 1;}
    }
  printf("selftest PASS: map119_inv round-trip rounds=1..12, 2000 states each\n");
  return 0;
}
static int bench(unsigned rounds,uint64_t n){
  double t0=omp_get_wtime();uint64_t acc=0;
  #pragma omp parallel reduction(+:acc)
  {
    uint64_t seed=0xabcdefULL+omp_get_thread_num()*99991ULL;
    W s[16];for(int i=0;i<16;i++)s[i]=(W)splitmix64(&seed);
    #pragma omp for schedule(static)
    for(uint64_t i=0;i<n;i++){s[0]+=(W)i;map119(s,rounds);acc+=s[0];}
  }
  double dt=omp_get_wtime()-t0;
  printf("bench rounds=%u n=%llu time=%.2fs rate=%.1f Mperm/s acc=%llu\n",
         rounds,(unsigned long long)n,dt,n/dt/1e6,(unsigned long long)acc);
  return 0;
}
static int boomerang(unsigned rounds,W delta,uint64_t n,uint64_t chunk){
  uint64_t whits[16]={0},full=0;
  double t0=omp_get_wtime();
  #pragma omp parallel
  {
    uint64_t lh[16]={0},lf=0;
    uint64_t seed=0xFEDCBA9876543210ULL^(chunk*1000003ULL+rounds*97ULL+delta
                  +(uint64_t)omp_get_thread_num()*13001ULL);
    #pragma omp for schedule(static)
    for(uint64_t i=0;i<n;i++){
      W p1[16],p2[16];
      for(int k=0;k<16;k++)p1[k]=p2[k]=(W)splitmix64(&seed);
      p2[0]^=delta;
      map119(p1,rounds);map119(p2,rounds);
      p1[0]^=delta;p2[0]^=delta;
      map119_inv(p1,rounds);map119_inv(p2,rounds);
      if((p1[0]^p2[0])==delta)lh[0]++;
      int all=1;
      for(int w=1;w<16;w++){if((p1[w]^p2[w])==0)lh[w]++;else all=0;}
      if(all&&(p1[0]^p2[0])==delta)lf++;
    }
    #pragma omp critical
    {for(int w=0;w<16;w++)whits[w]+=lh[w];full+=lf;}
  }
  double dt=omp_get_wtime()-t0;
  uint64_t mx=0;int argmx=0;
  for(int w=0;w<16;w++)if(whits[w]>mx){mx=whits[w];argmx=w;}
  printf("boomerang rounds=%u delta=0x%08x chunk=%llu n=%llu full=%llu max_word=w%d:%llu "
         "expected=%.4f time=%.1fs hits=",
         rounds,delta,(unsigned long long)chunk,(unsigned long long)n,
         (unsigned long long)full,argmx,(unsigned long long)mx,n/4294967296.0,dt);
  for(int w=0;w<16;w++)printf("%s%llu",w?",":"",(unsigned long long)whits[w]);
  printf("\n");fflush(stdout);
  return 0;
}
static int diffusion(unsigned rounds,uint64_t n,uint64_t chunk){
  uint64_t bit_cnt[512]={0},par55[16]={0},paraa[16]={0};
  double t0=omp_get_wtime();
  #pragma omp parallel
  {
    uint64_t lb[512]={0},l55[16]={0},laa[16]={0};
    uint64_t seed=0x7766554433221100ULL^(chunk*1000033ULL+rounds*53ULL
                  +(uint64_t)omp_get_thread_num()*12347ULL);
    #pragma omp for schedule(static)
    for(uint64_t i=0;i<n;i++){
      W a[16],b[16];
      for(int k=0;k<16;k++)a[k]=b[k]=(W)splitmix64(&seed);
      b[0]+=0x144cbc89u;
      map119(a,rounds);map119(b,rounds);
      for(int w=0;w<16;w++){
        W d=a[w]^b[w];
        l55[w]+=(uint64_t)__builtin_parity(d&0x55555555u);
        laa[w]+=(uint64_t)__builtin_parity(d&0xaaaaaaaau);
        while(d){unsigned bit=__builtin_ctz(d);lb[w*32+bit]++;d&=d-1;}
      }
    }
    #pragma omp critical
    {for(int k=0;k<512;k++)bit_cnt[k]+=lb[k];
     for(int w=0;w<16;w++){par55[w]+=l55[w];paraa[w]+=laa[w];}}
  }
  double thr=4.5/(2.0*sqrt((double)n)),maxb=0,maxp=0;int overb=0,overp=0,argb=0;
  for(int k=0;k<512;k++){double v=fabs((double)bit_cnt[k]/n-0.5);
    if(v>maxb){maxb=v;argb=k;} if(v>thr)overb++;}
  for(int w=0;w<16;w++){
    double v1=fabs((double)par55[w]/n-0.5),v2=fabs((double)paraa[w]/n-0.5);
    if(v1>maxp)maxp=v1; if(v2>maxp)maxp=v2;
    if(v1>thr)overp++; if(v2>thr)overp++;}
  printf("diffusion rounds=%u chunk=%llu n=%llu max_bit=%.7f(bit%d) over=%d/512 "
         "max_par=%.7f over_par=%d/32 thr4.5=%.7f time=%.1fs\n",
         rounds,(unsigned long long)chunk,(unsigned long long)n,maxb,argb,overb,
         maxp,overp,thr,omp_get_wtime()-t0);
  fflush(stdout);
  return 0;
}
static int sac(unsigned rounds,uint64_t bases){
  static uint64_t cnt[512][512];
  double t0=omp_get_wtime();
  #pragma omp parallel
  {
    static __thread uint64_t lc[512][512];
    memset(lc,0,sizeof lc);
    uint64_t seed=0x5AC5ACULL+rounds*131ULL+(uint64_t)omp_get_thread_num()*1000003ULL;
    #pragma omp for schedule(static)
    for(uint64_t base_i=0;base_i<bases;base_i++){
      W base[16],out0[16];
      for(int k=0;k<16;k++)base[k]=(W)splitmix64(&seed);
      memcpy(out0,base,sizeof base);map119(out0,rounds);
      for(int in=0;in<512;in++){
        W s[16];memcpy(s,base,sizeof s);
        s[in>>5]^=1u<<(in&31);
        map119(s,rounds);
        for(int w=0;w<16;w++){
          W d=s[w]^out0[w];
          while(d){unsigned bit=__builtin_ctz(d);lc[in][w*32+bit]++;d&=d-1;}
        }
      }
    }
    #pragma omp critical
    for(int i=0;i<512;i++)for(int j=0;j<512;j++)cnt[i][j]+=lc[i][j];
  }
  double sigma=0.5/sqrt((double)bases),sum=0,maxz=0;int over=0;
  for(int i=0;i<512;i++)for(int j=0;j<512;j++){
    double p=(double)cnt[i][j]/bases;sum+=p;
    double z=fabs(p-0.5)/sigma;if(z>maxz)maxz=z;if(z>4.5)over++;
  }
  printf("sac rounds=%u bases=%llu mean=%.6f max_z=%.2f over4.5=%d/262144 time=%.1fs\n",
         rounds,(unsigned long long)bases,sum/(512.0*512.0),maxz,over,omp_get_wtime()-t0);
  return 0;
}
static int integral(unsigned rounds,int d,int cubes,int high){
  if(d<1||d>32||cubes<1){fprintf(stderr,"integral requires 1<=d<=32 and cubes>=1\n");return 2;}
  double t0=omp_get_wtime();
  for(int c=0;c<cubes;c++){
    uint64_t seed=0xABCDEF0123456789ULL^((uint64_t)rounds*777+c);
    W base[16],cur[16],acc[16]={0};
    for(int k=0;k<16;k++)base[k]=(W)splitmix64(&seed);
    int bits[32];for(int b=0;b<d;b++)bits[b]=high?512-d+b:(c*29+b*21)%512;
    memcpy(cur,base,sizeof cur);
    uint64_t total=UINT64_C(1)<<d;
    for(uint64_t mask=0;mask<total;mask++){
      if(mask){unsigned b=__builtin_ctzll(mask);cur[bits[b]>>5]^=1u<<(bits[b]&31);}
      W st[16];memcpy(st,cur,sizeof st);map119(st,rounds);
      for(int k=0;k<16;k++)acc[k]^=st[k];
    }
    int zero=0;for(int k=0;k<16;k++)zero+=32-__builtin_popcount(acc[k]);
    printf("integral rounds=%u d=%d cube=%d selection=%s zero_bits=%d/512\n",
           rounds,d,c,high?"high":"distributed",zero);
  }
  printf("integral rounds=%u d=%d cubes=%d selection=%s time=%.1fs\n",
         rounds,d,cubes,high?"high":"distributed",omp_get_wtime()-t0);
  return 0;
}
int main(int argc,char**argv){
  if(argc<2){fprintf(stderr,"usage: %s selftest|bench|boomerang|diffusion|sac|integral ...\n",argv[0]);return 2;}
  if(!strcmp(argv[1],"selftest"))return selftest();
  if(!strcmp(argv[1],"bench"))return bench(atoi(argv[2]),strtoull(argv[3],0,10));
  if(!strcmp(argv[1],"boomerang"))
    return boomerang(atoi(argv[2]),(W)strtoul(argv[3],0,0),strtoull(argv[4],0,10),strtoull(argv[5],0,10));
  if(!strcmp(argv[1],"diffusion"))
    return diffusion(atoi(argv[2]),strtoull(argv[3],0,10),strtoull(argv[4],0,10));
  if(!strcmp(argv[1],"sac"))return sac(atoi(argv[2]),strtoull(argv[3],0,10));
  if(!strcmp(argv[1],"integral"))
    return integral(atoi(argv[2]),atoi(argv[3]),atoi(argv[4]),argc>5&&!strcmp(argv[5],"high"));
  fprintf(stderr,"unknown subcommand %s\n",argv[1]);return 2;
}

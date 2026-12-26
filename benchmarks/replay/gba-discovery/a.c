typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64; typedef long long s64;
typedef volatile u16 vu16; typedef volatile u32 vu32; typedef volatile u8 vu8;
#define R16(o) (*(vu16*)(0x04000000+(o)))
#define R32(o) (*(vu32*)(0x04000000+(o)))
#define SRAM ((vu8*)0x0e000000)
#define N __attribute__((noinline,noclone,used))
#define IW __attribute__((noinline,noclone,used,long_call,section(".iwram.t")))
#ifdef TH
#define ARMF __attribute__((target("arm")))
#else
#define ARMF __attribute__((target("thumb")))
#endif
u32 g_a,g_b,g_buf[64]; void(*g_cb)(int); int(*g_cb2)(int,int); u8 g_st;
/* polling and order */
N void vsync(void){ while(R16(6)>=160); while(R16(6)<160); }
N u32 timer32(void){ u32 h,l,h2; do{ h=R16(0x10c); l=R16(0x108); h2=R16(0x10c);}while(h!=h2); return h<<16|l; }
N void timer_setup(u32 rate){ R16(0x102)=0; R16(0x100)=0x10000-rate; R16(0x102)=0xc3; }
N void dma3(const void*s,void*d,u32 n){ R32(0xd4)=(u32)s; R32(0xd8)=(u32)d; R32(0xdc)=n|0x84000000; while(R32(0xdc)&0x80000000); }
N void dma_fill(u32 v,void*d,u32 n){ vu32 t=v; R32(0xd4)=(u32)&t; R32(0xd8)=(u32)d; R32(0xdc)=n|0x85000000; (void)R32(0xdc);}
N u32 dma_ram(void){ g_a=1; R32(0xd4)=0x08000100; R32(0xd8)=(u32)&g_a; R32(0xdc)=0x84000001; return g_a; }
N void ack(void){ u16 f=R16(0x202); R16(0x202)=f; *(vu16*)0x03007ff8|=f; }
N int ime_critical(int x){ u16 o=R16(0x208); R16(0x208)=0; g_a+=x; g_b=g_a^x; R16(0x208)=o; return g_a; }
N void irq_on(u32 m){ R16(0x208)=0; R16(0x200)|=m; if(m&1)R16(4)|=8; R16(0x208)=1; }
N u32 flash_id(void){ u32 id; SRAM[0x5555]=0xaa; SRAM[0x2aaa]=0x55; SRAM[0x5555]=0x90; for(vu32 i=0;i<20;i++); id=SRAM[1]<<8; id|=SRAM[0]; SRAM[0x5555]=0xaa; SRAM[0x2aaa]=0x55; SRAM[0x5555]=0xf0; SRAM[0x5555]=0xf0; return id; }
N int flash_wait(u32 a,u8 v){ u32 n=20000; while(SRAM[a]!=v){ if(!--n) return -1; } return 0; }
N void sram_w(const u8*s,u32 o,u32 n){ vu8*d=SRAM+o; while(n--) *d++=*s++; }
N int sram_verify(const u8*s,u32 o,u32 n){ vu8*d=SRAM+o; while(n--) if(*d++!=*s++) return n+1; return 0; }
N u32 volp(vu32*p){ u32 a=*p; u32 b=*p; return a-b; }
N u32 volp2(vu32*p,u32 v){ *p=v; *p=v; if(*p!=v) return 1; return *p; }
N u32 deadread(vu16*p){ *p; *p; return 7; }
N void same_reg(void){ R16(0x202)=1; R16(0x202)=1; R16(0x204)=0x4317; R16(0)=0x80; R16(0)=0x403; }
N u32 keys(void){ static u16 prev; u16 k=~R16(0x130)&0x3ff; u16 d=k&~prev; prev=k; return (u32)d<<16|k; }
N u8 byteread(void){ return *(vu8*)0x04000006; }
N void bytew(u8 v){ *(vu8*)0x04000208=v; *(vu8*)0x04000301=0; }
N u32 wave(const u32*w){ R32(0x90)=w[0]; R32(0x94)=w[1]; R32(0x98)=w[2]; R32(0x9c)=w[3]; return R32(0x90); }
N void ws1(u16*d){ const u16*s=(const u16*)0x0a001000; for(int i=0;i<8;i++) d[i]=s[i]; }
N u32 ws_const(void){ return *(const u32*)0x0c000100 + *(const u32*)0x080000a0; }
N void reg_loop(void){ for(int i=0;i<4;i++) R16(8+i*2)=i<<8; for(int i=3;i>=0;i--) R32(0x28+i*4)=0; }
/* arithmetic */
N s64 mul64(int a,int b){ return (s64)a*b; }
N u64 add64(u64 a,u64 b){ return a+b; }
N s64 sh64(s64 a,int n){ return a>>n; }
N int cmp64(s64 a,s64 b){ return a<b?-1:a>b; }
N u64 mla64(u64 a,u32 b,u32 c){ return a+(u64)b*c; }
N int div_(int a,int b){ return a/b; }
N int mod_(int a,int b){ return a%b; }
N u32 udivmod(u32 a,u32 b,u32*r){ *r=a%b; return a/b; }
N int div10(int a){ return a/10; }
N float fl(float a,float b){ return a*b+1.5f; }
N int fcmp(float a,float b){ return a<b; }
N double dd(double a,int b){ return a+b; }
N int stackargs(int a,int b,int c,int d,int e,int f,short g,s64 h){ return a-b+c-d+e*2-f*3+g+(int)h; }
N int callstack(int x){ return stackargs(x,2,3,4,5,6,7,0x100000009ll)+1; }
N int cbif(int x){ if(g_cb) g_cb(x); return x+1; }
N int cb2(int x){ return g_cb2(x,3)*2; }
N int tailcb(int x){ return g_cb2(x,9); }
N int tail(int x){ g_a=x; return div10(x+1); }
N int sw(int x){ switch(x){case 0:return g_a+3;case 1:return g_b*7;case 2:g_a=1;return 5;case 3:return 77;case 4:g_b=2;return 9;case 5:return g_a^g_b;case 6:return -3;case 7: g_a++; return 1;} return x*x; }
N int sw2(int c){ int r=0; switch(c){case 'a':r=g_a;break;case 'b':r=2+g_b;break;case 'c':g_a=c;case 'd':r=5;break;case 'e':r=g_a*3;break;case 'f':g_b=0;break;case 'g':r=99;break;case 'j':r=-9;break;default:r=12;} g_buf[1]=r; return r; }
ARMF N int othermode(int a,int b){ return (a*3)^(b>>2); }
N int callother(int a){ return othermode(a,a+5)+1; }
IW int fast(int a,int b){ int s=0; for(int i=0;i<a;i++) s+=g_buf[i&63]*b; return s; }
N int callfast(int a){ return fast(a,3)-1; }
N int rorx(u32 a){ return (a>>5|a<<27)+__builtin_bswap32(a); }
N int bits(int a){ return (a<<3>>20)+((unsigned)a>>31); }
typedef struct{ s64 a; int b; int c;} S;
N S retS(int x){ S s; s.a=x; s.b=x+1; s.c=x*2; return s; }
N int useS(int x){ S s=retS(x); return (int)s.a+s.b-s.c; }
N int sum(int n,...){ __builtin_va_list a; __builtin_va_start(a,n); int s=0; while(n--) s+=__builtin_va_arg(a,int); __builtin_va_end(a); return s; }
N int usesum(int x){ return sum(5,x,2,3,4,x+5); }
N u32 swpx(vu32*p,u32 v){ u32 r=*p; *p=v; return r;} 
N void halfs(short*p){ p[0]=p[1]+p[2]; p[3]=(signed char)p[4]; }
static const u16 tab[8]={3,1,4,1,5,9,2,6}; const char*const names[4]={"alpha","beta","gamma","delta"};
N int rom_table(int i){ return tab[i&7]+tab[3]; }
N const char*nm(int i){ return names[i]; }
N int cond_store(int x){ if(x>5) R16(0x54)=x; else R16(0x52)=x; return R16(0x54); }
N void waitkey(void){ while(R16(0x130)&8){ if(R16(4)&1) R16(0x54)=1; } }
N u32 rd_twice_mask(void){ return (R16(4)&1)+(R16(4)>>8); }
N void copyregs(void){ R16(0x10)=R16(0x130); R16(0x12)=R16(6); }
__attribute__((used,noinline)) void irqh(void){ u16 f=R16(0x200)&R16(0x202); if(f&1){g_a++;} if(f&8){R32(0xa0)=g_buf[g_st&63];} R16(0x202)=f; *(vu16*)0x03007ff8|=f; }
void irq_handler_dummy(void); void (*irq_handler)(void);
N void*memcpy(void*d,const void*s,u32 n){ u8*a=d; const u8*b=s; while(n--) *a++=*b++; return d; }
N void*memset(void*d,int c,u32 n){ u8*a=d; while(n--) *a++=c; return d; }
#include "calls.h"
int main(void){ *(void**)0x03007ffc=(void*)irqh; g_cb=(void(*)(int))othermode; g_cb2=othermode; calls(); for(;;); }

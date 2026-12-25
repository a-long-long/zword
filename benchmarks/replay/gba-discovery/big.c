/* A ROM with newlib and soft-float code linked in. */
#include "gba.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <ctype.h>
void (*irq_handler)(void);
static char text[256];
static int cmp_int(const void*a,const void*b){return *(const int*)a-*(const int*)b;}
static int cmp_str(const void*a,const void*b){return strcmp(*(char*const*)a,*(char*const*)b);}
struct Node{struct Node*next;int key;char name[12];};
static struct Node*table[32];
NOINLINE static unsigned hash(const char*s){unsigned h=5381;while(*s)h=h*33^(unsigned char)*s++;return h;}
NOINLINE static struct Node*insert(const char*s,int k){unsigned h=hash(s)&31;struct Node*n=malloc(sizeof*n);if(!n)return 0;n->next=table[h];n->key=k;strncpy(n->name,s,11);n->name[11]=0;table[h]=n;return n;}
NOINLINE static struct Node*find(const char*s){for(struct Node*n=table[hash(s)&31];n;n=n->next)if(!strcmp(n->name,s))return n;return 0;}
NOINLINE static double mean(const int*v,int n){double s=0;for(int i=0;i<n;i++)s+=v[i];return s/n;}
NOINLINE static float wave(float x){return sinf(x)*cosf(x*0.5f)+sqrtf(fabsf(x));}
NOINLINE static long parse(const char*s){long v=strtol(s,0,0);if(isupper((unsigned char)s[0]))v=-v;return v;}
typedef int(*Op)(int,int);
NOINLINE static int op_add(int a,int b){return a+b;}
NOINLINE static int op_div(int a,int b){return b?a/b:0;}
NOINLINE static int op_mod(int a,int b){return b?a%b:0;}
NOINLINE static int op_shift(int a,int b){return a<<(b&31);}
NOINLINE static int op_rand(int a,int b){return a+rand()%((b&7)+1);}
static const struct{const char*name;Op op;}ops[]={{"add",op_add},{"div",op_div},{"mod",op_mod},{"shift",op_shift},{"rand",op_rand}};
NOINLINE static int classify(int c){switch(c){case 'a':return 1;case 'b':return 7;case 'c':return 9;case 'd':return op_add(c,3);case 'e':return 22;case 'f':return 4;case 'g':return op_div(c,3);case 'h':return 8;default:return -1;}}
int main(void){int v[32];char*names[5];for(int i=0;i<32;i++)v[i]=rand();qsort(v,32,sizeof v[0],cmp_int);
for(int i=0;i<5;i++){names[i]=(char*)ops[i].name;insert(ops[i].name,i);}qsort(names,5,sizeof names[0],cmp_str);
int t=0;for(int i=0;i<5;i++){struct Node*n=find(names[i]);if(n)t+=ops[n->key].op(v[i],i);t+=classify(names[i][0]);}
snprintf(text,sizeof text,"%d %s %f %ld",t,names[0],mean(v,32),parse("0x20"));
REG16(0)=(u16)(int)wave((float)t);bios_vblank_wait();fill_line((u16*)0x06000000,3,240);t+=blend(1,2,3)+arm_mix(t,2,3)+bios_div_arm(t,3)+arm_apply(abs,t);
return t+checksum_words((u32*)v,32);}
void*_sbrk(int n){static char*p=(char*)0x02000000;char*q=p;p+=n;return q;}
int _write(int f,char*b,int n){return n;}int _read(int f,char*b,int n){return 0;}int _close(int f){return -1;}int _lseek(int f,int o,int w){return 0;}int _fstat(int f,void*s){return 0;}int _isatty(int f){return 1;}void _exit(int c){for(;;);}int _kill(int a,int b){return -1;}int _getpid(void){return 1;}

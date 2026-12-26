"""Write the generated sources of the measured ROMs: python3 generate.py OUTPUT_FOLDER

calls.h takes the address of every function of a.c. c.c, d.c and e.c hold random
arithmetic from fixed seeds, in functions so large that Thumb code needs BL to
jump within them.
"""

import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

C_HEAD = """typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef volatile u16 vu16; typedef volatile u32 vu32;
#define N __attribute__((noinline,noclone,used))
#define NR __attribute__((noreturn,noinline,noclone,used))
extern u8 ew[]; u32 g[64]; volatile u32 vg;
N void logv(u32 a,u32 b){ vg=a; vg=b; }
NR void hang(void){ for(;;) vg++; }
NR void fatal_a(int c){ logv(0x0200bc00,c); hang(); }
NR void fatal_b(int c){ vg=0x0200b0fe; logv(c,0x0800bd01); for(;;){ logv(1,2); } }
NR void fatal_c(int c){ vg=c; hang(); }
N int leaf_after(int x){ return x*3; }
NR void fatal_d(void){ for(;;) *(vu16*)0x04000000=0; }
N u32 noise0(u32 x){ return x+1; }"""

C_TAIL = """N int leaf_pool(int x){ g[3]=0x12345; return x; }
typedef int(*F)(int,int,int*); static const F ft[4]={big0,big1,big2,(F)leaf_after};
N int disp(int i,int a){ return ft[i&3](a,a,(int*)g); }
int main(void){ int r=disp(vg,3); if(r==5) fatal_a(r); return big3(r,r,(int*)g)+leaf_pool(r); }
void (*irq_handler)(void);"""

C_LINES = [
    "if(p[%d]>a){ b+=noise0(a^%d); if(b==%d) goto out; }",
    "a=a*%d+b; p[%d]=a-%d;",
    "c^=p[%d]; if(c==%d){ g[%d]=c; continue; }",
    "if(a==%d) break; b-=a>>%d; c+=%d;",
    "logv(a+%d,b-%d); a^=%d;",
    "g[%d]+=a; if(g[%d]>0x%dffu) return b;",
    "b=(b<<3)^c; if(b&%d) a+=%d; else c-=%d;",
]

DE_HEAD = """typedef unsigned int u32; 
#define N __attribute__((noinline,noclone,used))
u32 g[64]; volatile u32 vg;
"""
E_FILL = "N void fillb(u32*b,int x){ for(int i=0;i<200;i++) b[i]=x*i; }\n"
DE_LOG = "N void logv(u32 a,u32 b){ vg=a; vg=b; }"

# d.c and e.c call nothing from their large functions.
DE_LINES = ["if(p[%d]>a){ b+=a^%d; if(b==%d) goto out; }", *C_LINES[1:4], *C_LINES[5:]]


def large(numbers, opening, statements, templates, ending):
    """A function of `statements` random statements in one loop."""
    lines = [opening]
    for _ in range(statements):
        template = templates[numbers.randrange(len(templates))]
        lines.append(template % tuple(numbers.randrange(1, 30) for _ in range(3)))
    return "\n".join([*lines, "} out: g[1]=a; return %s; }" % ending])


def calls():
    """calls.h"""
    names = re.findall(
        r"\b(?:N|IW)\s+(?:const\s+)?\w+\s*\*?\s*(\w+)\(", (HERE / "a.c").read_text()
    )
    taken = " ".join("gtab=(F)%s;" % name for name in names if name != "_")
    return "typedef void(*F)(void);\nvolatile F gtab;\nN void calls(void){ %s }\n" % taken


def far_calls():
    """c.c: far calls to functions that never return, and far jumps."""
    numbers = random.Random(5)
    opening = (
        "N int big%d(int x,int y,int*p){ int a=x,b=y,c=0; if(x<0) fatal_a(x); if(y<0) fatal_b(y);"
        " if(!p) fatal_c(1); if(x==77) fatal_d();\n for(int i=0;i<y;i++){"
    )
    large_ones = [
        large(numbers, opening % index, statements, C_LINES, "a+b+c")
        for index, statements in enumerate([30, 120, 260, 500])
    ]
    return "\n".join([C_HEAD, *large_ones, C_TAIL])


def far_jumps(frame):
    """d.c, and e.c, whose functions have a frame of 800 bytes."""
    numbers = random.Random(11)
    buffer = " u32 buf[200]; fillb(buf,x);" if frame else ""
    opening = "N int m%d(int x,int y,int*p){ int a=x,b=y,c=0;" + buffer + " for(int i=0;i<y;i++){"
    ending = "a+b+c+buf[(u32)a%200]" if frame else "a+b+c"
    large_ones = [
        large(numbers, opening % index, 20 + index * 3, DE_LINES, ending) for index in range(60)
    ]
    tail = (
        "typedef int(*F)(int,int,int*);\nint main(void){ int r=0;"
        + "".join("r+=m%d(r,3,(int*)g);" % index for index in range(60))
        + " return r; }\nvoid (*irq_handler)(void);"
    )
    head = DE_HEAD + (E_FILL if frame else "") + DE_LOG
    return "\n".join([head, *large_ones, tail])


def main():
    output = Path(sys.argv[1])
    for name, text in [
        ("calls.h", calls()),
        ("c.c", far_calls()),
        ("d.c", far_jumps(False)),
        ("e.c", far_jumps(True)),
    ]:
        (output / name).write_text(text, newline="\n")


if __name__ == "__main__":
    main()

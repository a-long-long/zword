"""gen.py N FILE: N small x86-64 functions, each calls three others anywhere in the file (own code)"""
import random,sys
n=int(sys.argv[1]); r=random.Random(7); o=open(sys.argv[2],"w"); o.write(".text\n")
for i in range(n):
    a,b,c=(r.randrange(n) for _ in range(3))
    o.write(f".globl f{i}\n.hidden f{i}\n.type f{i},@function\n.p2align 4\nf{i}:\n push %rbx\n mov %edi,%ebx\n call f{a}\n lea {i%97}(%rax,%rbx),%edi\n call f{b}\n add %eax,%ebx\n mov %ebx,%edi\n call f{c}\n add %ebx,%eax\n pop %rbx\n ret\n.size f{i},.-f{i}\n")

/* A kernel-module-shaped object, written without kernel headers: the
 * sections, symbols and relocations of an out-of-tree ARM32 Linux module. */
extern int printk(const char *fmt, ...);
extern void *__kmalloc(unsigned long size, unsigned flags);
extern void kfree(const void *p);
extern int __register_chrdev(unsigned major, unsigned base, unsigned count,
                             const char *name, const void *fops);
extern void __unregister_chrdev(unsigned major, unsigned base, unsigned count,
                                const char *name);
extern unsigned long jiffies;

struct file_ops {
    int (*open)(void *inode, void *file);
    long (*ioctl)(void *file, unsigned cmd, unsigned long arg);
};

static int *g_buf;
static int g_major;
int zw_opens;

static int dev_open(void *inode, void *file) {
    zw_opens++;
    printk("zwkmod: open %d\n", zw_opens);
    return 0;
}

static long dev_ioctl(void *file, unsigned cmd, unsigned long arg) {
    if (cmd == 1) {
        g_buf[arg & 15] = jiffies;
        return 0;
    }
    if (cmd == 2)
        return g_buf[arg & 15];
    return -25;
}

static const struct file_ops zw_fops = { dev_open, dev_ioctl };

/* EXPORT_SYMBOL(zw_sum) */
int zw_sum(const int *p, int n) {
    int total = 0, i;
    for (i = 0; i < n; i++)
        total += p[i];
    return total;
}

/* A tail call to another function of the object, and one to the kernel. */
int zw_sum16(void) { return zw_sum(g_buf, 16); }
void zw_release(void) { kfree(g_buf); }

struct kernel_symbol { unsigned long value; const char *name; };
static const char __kstrtab_zw_sum[]
    __attribute__((section("__ksymtab_strings"), used, aligned(1))) = "zw_sum";
static const struct kernel_symbol __ksymtab_zw_sum
    __attribute__((section("___ksymtab+zw_sum"), used)) =
    { (unsigned long)&zw_sum, __kstrtab_zw_sum };

static int __attribute__((section(".init.text"), noinline)) zw_init(void) {
    g_buf = __kmalloc(16 * sizeof(int), 0x24000c0);
    if (!g_buf)
        return -12;
    g_major = __register_chrdev(0, 0, 256, "zwkmod", &zw_fops);
    if (g_major < 0) {
        kfree(g_buf);
        return g_major;
    }
    printk("zwkmod: major %d\n", g_major);
    return 0;
}

static void __attribute__((section(".exit.text"), noinline)) zw_exit(void) {
    __unregister_chrdev(g_major, 0, 256, "zwkmod");
    kfree(g_buf);
    printk("zwkmod: sum %d\n", zw_sum16());
}

int init_module(void) __attribute__((alias("zw_init")));
void cleanup_module(void) __attribute__((alias("zw_exit")));

static const char __mod_license[]
    __attribute__((section(".modinfo"), used, aligned(1))) = "license=GPL";
static const char __mod_description[]
    __attribute__((section(".modinfo"), used, aligned(1))) =
    "description=zword ARM32 relocatable object fixture";

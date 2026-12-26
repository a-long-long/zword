/* What modpost generates for a module: the module structure, the version
 * magic and the versions of the kernel symbols it uses. */
extern int init_module(void);
extern void cleanup_module(void);

struct module {
    int state;
    void *list[2];
    char name[56];
    char before_init[168];
    int (*init)(void);
    char before_exit[256];
    void (*exit)(void);
    char after[32];
};

struct module __this_module
    __attribute__((section(".gnu.linkonce.this_module"))) = {
    .name = "zwkmod",
    .init = init_module,
    .exit = cleanup_module,
};

static const char __mod_vermagic[]
    __attribute__((section(".modinfo"), used, aligned(1))) =
    "vermagic=4.9.0 SMP mod_unload ARMv7 p2v8 ";
static const char __mod_name[]
    __attribute__((section(".modinfo"), used, aligned(1))) = "name=zwkmod";
static const char __module_depends[]
    __attribute__((section(".modinfo"), used, aligned(1))) = "depends=";

struct modversion_info { unsigned long crc; char name[60]; };
static const struct modversion_info ____versions[]
    __attribute__((section("__versions"), used)) = {
    { 0x2f1ff3c5, "module_layout" },
    { 0x27e1a049, "printk" },
    { 0x037a0cba, "kfree" },
};

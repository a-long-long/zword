typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef volatile u16 vu16;
typedef volatile u32 vu32;

#define REG16(offset) (*(vu16 *)(0x04000000 + (offset)))
#define REG32(offset) (*(vu32 *)(0x04000000 + (offset)))
#define NOINLINE __attribute__((noinline))
#define IWRAM __attribute__((section(".iwram.text"), long_call, noinline))

void bios_vblank_wait(void);
int bios_div(int numerator, int denominator);
u32 bios_sqrt(u32 value);
void bios_cpu_set(const void *source, void *destination, u32 control);
void bios_lz77_vram(const void *source, void *destination);
int bios_div_arm(int numerator, int denominator);

extern void (*irq_handler)(void);

u32 checksum_words(const u32 *words, u32 count);
int arm_mix(int a, int b, int c);
int arm_apply(int (*step)(int), int value);
IWRAM void fill_line(u16 *line, u16 colour, u32 count);
IWRAM int blend(int a, int b, int weight);

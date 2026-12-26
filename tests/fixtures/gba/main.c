/* Thumb code of the "mixed" image. */
#include "gba.h"

typedef struct { int x, y, dx, dy; u16 colour, kind; } Actor;

static const u16 palette[8] = { 0, 0x1f, 0x3e0, 0x7c00, 0x7fff, 0x3ff, 0x7c1f, 0x7fe0 };
static const u32 seeds[4] = { 0x08000101, 0x12345678, 0x08000200, 7 };
const char save_library[] __attribute__((used, aligned(4))) = "SRAM_V113";

void (*irq_handler)(void);
static Actor actors[6];
static u32 frame_count;
static u32 random_state = 0x1234;
static u16 line_buffer[240] __attribute__((section(".ewram")));

NOINLINE static void on_vblank(void) { frame_count++; }

NOINLINE static u32 next_random(void)
{
    random_state = random_state * 1103515245 + 12345;
    return random_state >> 16;
}

NOINLINE static void load_palette(void)
{
    bios_cpu_set(palette, (void *)0x05000000, 8);
    REG32(0xd4) = (u32)palette;
    REG32(0xd8) = 0x05000200;
    REG32(0xdc) = 0x80000008;
}

NOINLINE static u16 read_keys(void) { return ~REG16(0x130) & 0x3ff; }

NOINLINE static void move_still(Actor *actor) { actor->dx = 0; actor->dy = 0; }
NOINLINE static void move_line(Actor *actor) { actor->x += actor->dx; actor->y += actor->dy; }
NOINLINE static void move_wander(Actor *actor)
{
    actor->dx = (int)(next_random() & 3) - 1;
    actor->dy = (int)(next_random() & 3) - 1;
    move_line(actor);
}
NOINLINE static void move_bounce(Actor *actor)
{
    move_line(actor);
    if (actor->x < 0 || actor->x > 239)
        actor->dx = -actor->dx;
    if (actor->y < 0 || actor->y > 159)
        actor->dy = -actor->dy;
}

typedef void (*Move)(Actor *);
static const Move moves[4] = { move_still, move_line, move_wander, move_bounce };

NOINLINE static int score(int kind, int value)
{
    switch (kind) {
    case 0: return value + 1;
    case 1: return value * 3;
    case 2: return value - 7;
    case 3: return bios_div(value, 10);
    case 4: return (int)bios_sqrt((u32)value);
    case 5: return value ^ 0x55;
    case 6: return arm_mix(value, 2, 3);
    case 7: return bios_div_arm(value, 3);
    default: return 0;
    }
}

NOINLINE static int twice(int value) { return value * 2 + (int)frame_count; }

NOINLINE static void save_byte(u32 offset, u8 value) { ((volatile u8 *)0x0e000000)[offset] = value; }
NOINLINE static u8 load_byte(u32 offset) { return ((volatile u8 *)0x0e000000)[offset]; }

NOINLINE static void draw(const Actor *actor)
{
    u16 *vram = (u16 *)0x06000000;
    vram[actor->y * 240 + actor->x] = (u16)blend(actor->colour, palette[actor->kind], 8);
}

NOINLINE static void set_up(void)
{
    irq_handler = on_vblank;
    REG16(0x00) = 0x0403;
    REG16(0x04) = 8;
    REG16(0x200) = 1;
    REG16(0x208) = 1;
    REG16(0x100) = 0xc000;
    REG16(0x102) = 0x83;
    REG16(0x80) = 0x1177;
    REG16(0x204) = 0x4317;
    for (u32 i = 0; i < 6; i++) {
        actors[i].x = (int)(next_random() % 240);
        actors[i].kind = i & 3;
        actors[i].colour = palette[i];
    }
}

int main(void)
{
    u32 total = checksum_words(seeds, 4);
    set_up();
    load_palette();
    for (;;) {
        u16 keys = read_keys();
        bios_vblank_wait();
        fill_line(line_buffer, palette[frame_count & 7], 240);
        for (u32 i = 0; i < 6; i++) {
            moves[actors[i].kind](&actors[i]);
            draw(&actors[i]);
            total += (u32)score((int)i + (keys & 7), actors[i].x);
        }
        total += (u32)arm_apply(twice, (int)total);
        if (keys & 8)
            save_byte(0, (u8)total);
        if (load_byte(0) == 0x5a)
            return (int)total;
    }
}

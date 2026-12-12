// upgrade.mm - lop nang cap cho libbypass.a (iOS arm64, Free Fire)
//
// Muc tieu: bo sung nhung tang ma archive hien tai KHONG lam, va sua 2 loi se
// lam link fail neu goi API cua lib sai:
//
//   1. API cua lib la C++ (mangled): _Z25StaticInlineHookFunction2PvyS_
//      -> phai khai bao dung prototype C++ (void*, unsigned long long, void*),
//         KHONG duoc extern "C", neu khong linker tim _StaticInlineHookFunction2
//         va bao "undefined symbol".
//   2. Zexis(argc, argv, envp) da duoc freefire.mm.o goi va hook.c dinh nghia
//      (mach exception server de che breakpoint). Khong duoc dinh nghia lai.
//
// Archive da co san (khong hook lai, tranh xung dot):
//   stat / lstat / fopen / opendir / readdir / closedir / fcntl / dlsym / CC_MD5 /
//   dyld_get_image_header / msg_send cua UIDevice & NSFileManager (mot phan),
//   sigcheck1..3 (patch chu ky), mach exception server.
//
// File nay them:
//   - ptrace(PT_DENY_ATTACH), sysctl(KERN_PROC_PID) xoa P_TRACED, getppid
//   - task_get_exception_ports -> KERN_FAILURE (che debugger attach)
//   - dyld_get_image_name / dyld_image_count / dladdr (che tweak/frida image)
//   - NSFileManager / UIApplication (che duong dan jailbreak con lai)
//   - zero 8 export report cua AnoSDK neu tim thay symbol
//   - string hunter: tim chuoi detect trong main binary, log RVA tung build
//     (lib goc patch cung RVA nen vo moi ban game; hunter nay tu tim lai)
//
// Build: xem build.sh. Link cung bypass.a voi -all_load.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#include <ctype.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_types.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/task.h>
#include <objc/runtime.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

// iOS SDK khong ship sys/ptrace.h (header chi co tren macOS).
#if __has_include(<sys/ptrace.h>)
#include <sys/ptrace.h>
#endif
#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif

// ---------------------------------------------------------------- lib API
// Chu ky da verify bang disasm (bypass.a: freefire.mm.o @0x2bb4):
//   str x2,[record+0x48] ; ldr x8,[record+0x28] ; add x0,x8,addr
// -> tra ve con tro trampoline (goi ham goc), NULL neu that bai.
#if defined(UP_NO_ARCHIVE)
// Build chan doan khong co bypass.a: hook tra NULL -> moi tang thanh no-op,
// chi con log. Dung de phan biet crash do archive hay do chinh viec inject.
void* StaticInlineHookFunction2(void* addr, unsigned long long unused, void* replace) {
    (void)addr; (void)unused; (void)replace;
    return NULL;
}
#else
void* StaticInlineHookFunction2(void* addr, unsigned long long unused, void* replace);
#endif

#define LOG(fmt, ...) ffup_log(fmt, ##__VA_ARGS__)

enum {
    UP_PTRACE = 1 << 0,
    UP_SYSCTL = 1 << 1,
    UP_DYLD   = 1 << 2,
    UP_OBJC   = 1 << 3,
    UP_ANO    = 1 << 4,
    UP_SCAN   = 1 << 5,       // hunter: chi log RVA
    UP_SCAN_PATCH = 1 << 6    // hunter: hook ham chua chuoi -> return 0 (co rui ro)
};

// Mac dinh 0 = che do chan doan: khong hook gi, chi ghi log.
// Bat tung tang bang file $HOME/Documents/ffup.flags (1 so nguyen, vd: 1, 3, 7, 15, 31).
static int g_flags = 0;
static FILE* g_log = NULL;

static void ffup_log(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char buf[1024];
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    NSLog(@"[ffup] %s", buf);
    if (g_log) {
        fprintf(g_log, "%s\n", buf);
        fflush(g_log);
    }
}

static void ffup_log_open(void) {
    const char* home = getenv("HOME");
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/ffup.log", home ? home : "/tmp");
    g_log = fopen(path, "a");
    ffup_log("---- ffup start pid=%d home=%s ----", getpid(), home ? home : "?");
}

static int ffup_flags_read(void) {
    const char* home = getenv("HOME");
    char path[512];
    snprintf(path, sizeof(path), "%s/Documents/ffup.flags", home ? home : "/tmp");
    FILE* f = fopen(path, "r");
    if (!f) {
        ffup_log("flags file khong co -> 0 (chan doan)");
        return 0;
    }
    int v = 0;
    if (fscanf(f, "%d", &v) != 1) v = 0;
    fclose(f);
    ffup_log("flags file = %d", v);
    return v;
}


static const char* kSuspect[] = {
    "frida", "cydia", "substrate", "ellekit", "libhooker", "substitute",
    "tweak", "zexis", "bypass", "/var/jb", "mobilesubstrate", "sslkillswitch",
    "dopamine", "palera1n", "checkra1n", "sileo",
};
static const int kSuspectCount = (int)(sizeof(kSuspect) / sizeof(kSuspect[0]));

static bool suspicious(const char* s) {
    if (!s) return false;
    char low[512];
    size_t n = strnlen(s, sizeof(low) - 1);
    for (size_t i = 0; i < n; i++) low[i] = (char)tolower((unsigned char)s[i]);
    low[n] = 0;
    for (int i = 0; i < kSuspectCount; i++) {
        if (strstr(low, kSuspect[i])) return true;
    }
    return false;
}

static void* hook(void* target, void* replace) {
    if (!target || !replace) return NULL;
    return StaticInlineHookFunction2(target, 0, replace);
}

// ---------------------------------------------------------------- ptrace / ppid
static int (*orig_ptrace)(int, pid_t, void*, int);
static int hooked_ptrace(int req, pid_t pid, void* addr, int data) {
    if (req == PT_DENY_ATTACH) return 0;
    return orig_ptrace ? orig_ptrace(req, pid, addr, data) : -1;
}

static pid_t hooked_getppid(void) { return 1; }

// ---------------------------------------------------------------- sysctl
// Khong dung struct kinfo_proc (layout iOS khac macOS, de vo khi compile):
// hoi that vao buffer tam, roi tra buffer 0 -> p_flag=0, p_comm rong.
static int (*orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t);
static int hooked_sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp,
                         void* newp, size_t newlen) {
    if (name && namelen >= 4 && name[0] == CTL_KERN && name[1] == KERN_PROC &&
        name[2] == KERN_PROC_PID && oldp && oldlenp) {
        const size_t cap = *oldlenp;
        if (cap > 0 && cap <= 4096 && orig_sysctl) {
            void* tmp = calloc(1, cap);
            if (tmp) {
                size_t got = cap;
                const int r = orig_sysctl(name, namelen, tmp, &got, newp, newlen);
                if (r == 0) {
                    memset(oldp, 0, cap);
                    *oldlenp = got;
                    free(tmp);
                    return 0;
                }
                free(tmp);
                return r;
            }
        }
    }
    return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
}

// ---------------------------------------------------------------- debugger
// task_get_exception_ports la duong pho bien de hoi "co ai attach khong".
static kern_return_t (*orig_get_exc_ports)(task_t, exception_mask_t, exception_mask_array_t,
                                           mach_msg_type_number_t*, exception_handler_array_t,
                                           exception_behavior_array_t, thread_state_flavor_array_t);
static kern_return_t hooked_get_exc_ports(task_t task, exception_mask_t mask,
                                          exception_mask_array_t masks, mach_msg_type_number_t* count,
                                          exception_handler_array_t handlers,
                                          exception_behavior_array_t behaviors,
                                          thread_state_flavor_array_t flavors) {
    (void)task; (void)mask; (void)masks; (void)handlers; (void)behaviors; (void)flavors;
    if (count) *count = 0;
    return KERN_FAILURE;
}

// ---------------------------------------------------------------- dyld
static uint32_t (*orig_image_count)(void);
static const char* (*orig_image_name)(uint32_t);
static int (*orig_dladdr)(const void*, Dl_info*);

static uint32_t hooked_image_count(void) {
    return orig_image_count ? orig_image_count() : 0;
}

static const char* hooked_image_name(uint32_t i) {
    const char* n = orig_image_name ? orig_image_name(i) : NULL;
    if (suspicious(n)) return "/usr/lib/libSystem.B.dylib";
    return n;
}

static int hooked_dladdr(const void* addr, Dl_info* info) {
    int r = orig_dladdr ? orig_dladdr(addr, info) : 0;
    if (r && info && suspicious(info->dli_fname)) {
        info->dli_fname = "/usr/lib/libSystem.B.dylib";
        info->dli_sname = NULL;
    }
    return r;
}

// ---------------------------------------------------------------- ObjC
static NSArray* (*orig_contents)(id, SEL, NSString*, NSError**);
static NSArray* hooked_contents(id self, SEL _cmd, NSString* path, NSError** err) {
    NSArray* a = orig_contents ? orig_contents(self, _cmd, path, err) : nil;
    if (suspicious(path.UTF8String)) return @[];
    NSMutableArray* out = [NSMutableArray array];
    for (NSString* e in a) {
        if (!suspicious(e.UTF8String)) [out addObject:e];
    }
    return out;
}

static BOOL (*orig_can_open)(id, SEL, NSURL*);
static BOOL hooked_can_open(id self, SEL _cmd, NSURL* url) {
    if (suspicious(url.absoluteString.UTF8String)) return NO;
    return orig_can_open ? orig_can_open(self, _cmd, url) : NO;
}

// ---------------------------------------------------------------- AnoSDK
static int zero_int(void) { return 0; }

static void install_ano(void) {
    const char* syms[] = {
        "AnoSDKGetReportData", "AnoSDKGetReportData2", "AnoSDKGetReportData3",
        "AnoSDKGetReportData4", "AnoSDKForExport",
        "AnoSDKDelReportData", "AnoSDKDelReportData3", "AnoSDKDelReportData4",
    };
    int n = 0;
    const int total = (int)(sizeof(syms) / sizeof(syms[0]));
    for (int i = 0; i < total; i++) {
        void* p = dlsym(RTLD_DEFAULT, syms[i]);
        if (p && hook(p, (void*)zero_int)) n++;
    }
    // Anogs static vao main binary thuong bi strip khoi dynamic symbol table:
    // dlsym tra NULL la binh thuong -> hunter ben duoi lo phan tim theo chuoi.
    LOG("AnoSDK report hooks: %d/%d", n, total);
}

// ---------------------------------------------------------------- arm64 decode
static uint64_t adrp_target(uint32_t insn, uint64_t pc) {
    const uint64_t immlo = (insn >> 29) & 3;
    const uint64_t immhi = (insn >> 5) & 0x7FFFF;
    uint64_t imm = (immhi << 2) | immlo;
    if (imm & (1ULL << 20)) imm |= ~((1ULL << 21) - 1);   // sign-extend 21 bit
    return (pc & ~0xFFFULL) + (imm << 12);
}

// add xD, xN, #imm12 {, lsl #12}
static bool decode_add_imm(uint32_t insn, uint32_t* rn, uint64_t* imm) {
    if ((insn & 0x7F800000) != 0x11000000) return false;
    *rn = (insn >> 5) & 0x1F;
    const uint64_t imm12 = (insn >> 10) & 0xFFF;
    const uint64_t sh = (insn >> 22) & 1;
    *imm = imm12 << (12 * sh);
    return true;
}

// LC_FUNCTION_STARTS: bang ULEB128 delta co san trong Mach-O production build.
// Dung bang nay thay vi doan prologue -> dung chinh xac function start.
#define UP_MAX_FUNCS 65536
static uint64_t g_funcs[UP_MAX_FUNCS];
static int g_func_n = 0;

static void load_function_starts(const struct mach_header_64* h, uint64_t text_vmaddr) {
    const struct load_command* lc = (const struct load_command*)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        if (lc->cmd == LC_FUNCTION_STARTS) {
            const struct linkedit_data_command* ld = (const struct linkedit_data_command*)lc;
            const uint8_t* p = (const uint8_t*)h + ld->dataoff;
            const uint8_t* end = p + ld->datasize;
            const uint64_t base = (uint64_t)(uintptr_t)h - text_vmaddr;
            uint64_t addr = base;
            g_func_n = 0;
            while (p < end && g_func_n < UP_MAX_FUNCS) {
                uint64_t delta = 0;
                int shift = 0;
                uint8_t b;
                do {
                    if (p >= end) return;
                    b = *p++;
                    delta |= (uint64_t)(b & 0x7F) << shift;
                    shift += 7;
                } while ((b & 0x80) && shift < 64);
                if (delta == 0) break;          // terminator
                addr += delta;
                g_funcs[g_func_n++] = addr;
            }
            return;
        }
        lc = (const struct load_command*)((const char*)lc + lc->cmdsize);
    }
}

static uint64_t find_function_start(uint64_t xref) {
    if (g_func_n == 0) return 0;                 // binary bi strip: khong patch
    int lo = 0, hi = g_func_n - 1, best = -1;
    while (lo <= hi) {
        const int mid = (lo + hi) / 2;
        if (g_funcs[mid] <= xref) { best = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return best >= 0 ? g_funcs[best] : 0;
}

static uint64_t g_hooked[64];
static int g_hooked_n = 0;

static void hunt_image(const struct mach_header_64* h, intptr_t slide, const char* img) {
    const uint64_t base = (uint64_t)(uintptr_t)h;
    const struct load_command* lc = (const struct load_command*)(h + 1);
    uint64_t cstring_lo = 0, cstring_hi = 0, text_lo = 0, text_hi = 0, text_vmaddr = 0;

    for (uint32_t i = 0; i < h->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) text_vmaddr = seg->vmaddr;
            const struct section_64* sec = (const struct section_64*)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
                const uint64_t a = sec->addr + (uint64_t)slide;
                if (strcmp(sec->sectname, "__cstring") == 0) { cstring_lo = a; cstring_hi = a + sec->size; }
                if (strcmp(sec->sectname, "__text") == 0) { text_lo = a; text_hi = a + sec->size; }
            }
        }
        lc = (const struct load_command*)((const char*)lc + lc->cmdsize);
    }
    if (!cstring_lo || !text_lo) return;

    load_function_starts(h, text_vmaddr);
    LOG("scan %s text +0x%llx..+0x%llx funcs %d", img, text_lo - base, text_hi - base, g_func_n);

    static const char* keys[] = {
        "inline_hook_opcode_dismatch", "is_root", "emulator_name", "TSS_SDK_SIGDATA",
        "jailbreak", "substrate", "frida", "anogs", "AnoSDK", "debugger",
        "speed_hack", "memory_scan",
    };
    const int nk = (int)(sizeof(keys) / sizeof(keys[0]));

    // gom het dia chi chuoi truoc, roi quet __text 1 lan (tranh nk lan quet)
    uint64_t want[32];
    const char* wname[32];
    int wn = 0;
    for (int k = 0; k < nk && wn < 32; k++) {
        const size_t kl = strlen(keys[k]);
        for (uint64_t p = cstring_lo; p + kl + 1 <= cstring_hi; p++) {
            if (memcmp((const void*)p, keys[k], kl + 1) == 0) {
                want[wn] = p;
                wname[wn] = keys[k];
                wn++;
                break;
            }
        }
    }
    if (wn == 0) return;

    for (uint64_t pc = text_lo; pc + 8 < text_hi; pc += 4) {
        const uint32_t w0 = *(uint32_t*)pc;
        if ((w0 & 0x9F000000) != 0x90000000) continue;    // adrp
        const uint32_t w1 = *(uint32_t*)(pc + 4);
        uint32_t rn;
        uint64_t imm;
        if (!decode_add_imm(w1, &rn, &imm)) continue;
        if (rn != (w0 & 0x1F)) continue;                   // add doc dung page cua adrp
        const uint64_t target = adrp_target(w0, pc) + imm;

        for (int j = 0; j < wn; j++) {
            if (target != want[j]) continue;
            const uint64_t fn = find_function_start(pc);
            LOG("hunt '%s' xref +0x%llx fn +0x%llx", wname[j], pc - base, (fn ? fn : pc) - base);
            if (!fn || !(g_flags & UP_SCAN_PATCH)) break;

            bool dup = false;
            for (int h = 0; h < g_hooked_n; h++) if (g_hooked[h] == fn) dup = true;
            if (dup) break;
            if (g_hooked_n < 64) g_hooked[g_hooked_n++] = fn;
            LOG("hunt patch '%s' fn +0x%llx -> %s", wname[j], fn - base,
                hook((void*)fn, (void*)zero_int) ? "ok" : "fail");
            break;
        }
    }
}

static void hunt_all(void) {
    const uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header* h = _dyld_get_image_header(i);
        if (!h || h->magic != MH_MAGIC_64) continue;
        const char* nm = _dyld_get_image_name(i);
        if (!nm) continue;
        // chi quet image cua game
        if (!strstr(nm, "FreeFire") && !strstr(nm, "UnityFramework")) continue;
        hunt_image((const struct mach_header_64*)h, _dyld_get_image_vmaddr_slide(i), nm);
    }
}

// ---------------------------------------------------------------- install
static void install(int flags) {
    g_flags = flags;
    LOG("install begin flags=%d", flags);

    if (flags & UP_PTRACE) {
        LOG("layer ptrace");
        orig_ptrace = (int (*)(int, pid_t, void*, int))hook(dlsym(RTLD_DEFAULT, "ptrace"),
                                                           (void*)hooked_ptrace);
        hook(dlsym(RTLD_DEFAULT, "getppid"), (void*)hooked_getppid);
        orig_get_exc_ports = (kern_return_t (*)(task_t, exception_mask_t, exception_mask_array_t,
                                                mach_msg_type_number_t*, exception_handler_array_t,
                                                exception_behavior_array_t, thread_state_flavor_array_t))
            hook(dlsym(RTLD_DEFAULT, "task_get_exception_ports"), (void*)hooked_get_exc_ports);
        LOG("layer ptrace done %p %p", (void*)orig_ptrace, (void*)orig_get_exc_ports);
    }
    if (flags & UP_SYSCTL) {
        LOG("layer sysctl");
        orig_sysctl = (int (*)(int*, u_int, void*, size_t*, void*, size_t))
            hook(dlsym(RTLD_DEFAULT, "sysctl"), (void*)hooked_sysctl);
        LOG("layer sysctl done %p", (void*)orig_sysctl);
    }
    if (flags & UP_DYLD) {
        LOG("layer dyld");
        orig_image_count = (uint32_t (*)(void))hook(dlsym(RTLD_DEFAULT, "dyld_image_count"),
                                                    (void*)hooked_image_count);
        orig_image_name = (const char* (*)(uint32_t))hook(dlsym(RTLD_DEFAULT, "dyld_get_image_name"),
                                                          (void*)hooked_image_name);
        orig_dladdr = (int (*)(const void*, Dl_info*))hook(dlsym(RTLD_DEFAULT, "dladdr"),
                                                           (void*)hooked_dladdr);
        LOG("layer dyld done %p %p %p", (void*)orig_image_count, (void*)orig_image_name, (void*)orig_dladdr);
    }
    if (flags & UP_OBJC) {
        LOG("layer objc");
        Method m = class_getInstanceMethod([NSFileManager class],
                                          @selector(contentsOfDirectoryAtPath:error:));
        if (m) orig_contents = (NSArray* (*)(id, SEL, NSString*, NSError**))
            method_setImplementation(m, (IMP)hooked_contents);
        Method u = class_getInstanceMethod([UIApplication class], @selector(canOpenURL:));
        if (u) orig_can_open = (BOOL (*)(id, SEL, NSURL*))method_setImplementation(u, (IMP)hooked_can_open);
        LOG("layer objc done");
    }
    if (flags & UP_ANO) {
        LOG("layer ano");
        install_ano();
    }
    if (flags & UP_SCAN) {
        LOG("layer scan");
        hunt_all();
        LOG("layer scan done");
    }

    LOG("install end");
}

// Tre 0.5s de constructor cua lib goc (bypass.a) hook xong truoc.
__attribute__((constructor)) static void ffup_ctor(void) {
    ffup_log_open();
#if defined(UP_NO_ARCHIVE)
    LOG("build = NO ARCHIVE (stub hooker)");
#else
    LOG("build = CO ARCHIVE (bypass.a)");
#endif
    g_flags = ffup_flags_read();
    LOG("ctor xong, hen install sau 0.5s");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        @try {
            install(g_flags);
        } @catch (NSException* e) {
            LOG("EXCEPTION %s: %s", e.name.UTF8String, e.reason.UTF8String);
        }
    });
}

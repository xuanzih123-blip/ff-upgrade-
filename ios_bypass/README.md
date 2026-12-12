# Nang cap bypass.a (iOS arm64) - FF 1.132.x

## 1. Trong archive co gi (da boc bang script trong repo)

`bypass.a` la fat Mach-O -> 17 object arm64:

| object | vai tro |
|---|---|
| `freefire.mm` | 373 symbol, 151 import: hook `stat/lstat/fopen/opendir/readdir/closedir/fcntl/dlsym/CC_MD5`, `hooked_sigcheck1..3`, `ActiveCodePatch`, `add_hook_section`, `find_hook_block`, `get_base_address`, `check_text` |
| `hook.c` | entry **`Zexis(argc, argv, envp)`** + `ZexisUnhook` + mach exception server (`catch_mach_exception_raise*`, `mach_msg_server`) de che breakpoint |
| `MTLSClient.mm` | client mTLS rieng (Network.framework + Security) |
| `mach_excServer.c` | MIG server cho exception handler |
| `unzip*.c`, `ioapi.c`, `mz_*.c` | miniz + unzip |

`freefire.mm` goi `Zexis` (reloc tai `__text+0x9ab0`), `hook.c` dinh nghia no.
Init cua lib giai ma chuoi bang XOR roi tinh san 6 dia chi `base + RVA`:

```
0x0916EA7C  0x094C8164  0x0958D0E8  0x0967EF44  0x09680BCC  0x096CE3DC
```

Day la kieu patch cung theo build -> game update la vo. Do la ly do chinh phai
them tang "tu tim lai offset" ben duoi.

## 2. `upgrade.mm` them gi

| tang | viec lam | ghi chu |
|---|---|---|
| ptrace/getppid | `PT_DENY_ATTACH` -> 0, `getppid` -> 1 | archive khong hook 2 cai nay |
| sysctl | `KERN_PROC_PID` xoa `P_TRACED`, `p_ppid = 1` | `isDebugger()` kieu cu |
| exception ports | `task_get_exception_ports` -> `KERN_FAILURE`, count 0 | che debugger attach |
| dyld | `dyld_get_image_name`/`dladdr` tra ve `/usr/lib/libSystem.B.dylib` cho image dang nghi | che frida/tweak |
| ObjC | `NSFileManager contentsOfDirectoryAtPath:` loc entry, `UIApplication canOpenURL:` -> NO | cydia://, /var/jb |
| AnoSDK | hook 8 export report -> `mov w0,#0; ret` neu `dlsym` thay | iOS thuong static + strip -> thuong 0/8, xem hunter |
| hunter | quet `__cstring` cua `FreeFire`/`UnityFramework`, tim `adrp+add` xref, doi chieu `LC_FUNCTION_STARTS` de ra RVA | log moi build, patch tuy chon |

Khong hook lai `stat/lstat/fopen/opendir/readdir/fcntl/dlsym` vi archive da hook;
hook chong len nhau bang cung engine inline se de gay crash.

## 3. Hai loi link phai tranh

1. `StaticInlineHookFunction2` la symbol C++ mangled `_Z25StaticInlineHookFunction2PvyS_`.
   Khai bao phai la prototype C++ thuong:

   ```cpp
   void* StaticInlineHookFunction2(void* addr, unsigned long long unused, void* replace);
   ```

   Neu viet `extern "C"` linker se tim `_StaticInlineHookFunction2` -> undefined.
   Tra ve con tro trampoline (goi ham goc), da verify tai `freefire.mm.o@0x2bb4`.

2. Khong duoc dinh nghia lai `Zexis` - `hook.c` da co, `freefire.mm.o` da goi.

## 4. Build

```sh
cp /duong/dan/bypass.a ios_bypass/
cd ios_bypass
./build.sh                 # arm64, iOS 14.0
ARCH=arm64e ./build.sh     # device arm64e
```

`-force_load` la bat buoc: khong co object nao ben ngoai tham chieu archive, nen
khong ep thi linker se bo constructor va ca lib.

### Khong co mac? Build bang GitHub Actions

`.github/workflows/build-dylib.yml` build tren `macos-14` va upload
`libffupgrade.dylib` thanh artifact. Push repo len GitHub -> Actions ->
`build-dylib` -> Run workflow. `ios_bypass/bypass.a` da nam trong repo nen
khong can upload gi them.

### Tiem vao FF

```sh
brew install ldid optool
./inject.sh FreeFire-decrypted.ipa libffupgrade.dylib
# -> FreeFire-decrypted-modded.ipa, cai bang TrollStore
```

Check sau khi build:

```sh
nm -u libffupgrade.dylib | grep -E "StaticInlineHookFunction2|Zexis"
# phai thay _Z25StaticInlineHookFunction2PvyS_ (dang C++), khong phai _StaticInline...
otool -L libffupgrade.dylib | grep -E "ffupgrade|Foundation|UIKit|Security|Network"
```

IPA phai la ban **da giai ma FairPlay**; inject vao IPA App Store goc thi binary
van la ban ma hoa, app chet truoc khi dylib kip chay.

## 5. Hunter (phan quan trong nhat)

Mac dinh chi **log**:

```
[ffup] scan /.../FreeFire text +0x4000..+0x9f0000 funcs 21483
[ffup] hunt 'inline_hook_opcode_dismatch' xref +0x1f2a44 fn +0x1f2a10
[ffup] hunt 'is_root' xref +0x22b118 fn +0x22b0e0
```

`fn +0x...` chinh la RVA de dua vao `ActiveCodePatch(path, rva, hash)` cua archive,
hoac tu hook bang `StaticInlineHookFunction2`.

Muon hook luon trong 1 lan chay: sua `g_flags` them `UP_SCAN_PATCH`:

```cpp
static int g_flags = ... | UP_SCAN | UP_SCAN_PATCH;
```

Patch mode hook **dau ham** (lay tu `LC_FUNCTION_STARTS`, khong phai doan prologue)
va cho return 0. Chi bat khi da xem log va biet ham do tra bool/int; ham tra struct
hoac con tro se chet.

## 6. Da verify / chua verify

Da verify (co script trong repo goc):

- `verify_scanner3.py`: decoder `adrp+add` khop capstone **1465/1465** cap tren code
  that cua `bypass.a`; matcher tim duoc **4142** xref `adrp+add -> .rodata` tren
  `libanogs.so` da link, doc ra chuoi that (`7.7.50.28931`, `SetKV|`, ...).
- `ios_bypass/verify_uleb.py`: parser `LC_FUNCTION_STARTS` (ULEB128 delta, terminator,
  bang bi cat) + binary search: PASS.

Chua verify:

- Chua build/chay duoc o day (khong co macOS/Xcode/device). Compile va test runtime
  phai lam tren may that.
- Chua biet ban iOS nay co `LC_FUNCTION_STARTS` hay bi strip; neu `funcs 0` trong log
  thi hunter chi log xref, khong patch (dung y do).
- `AnoSDK*` tren iOS nhieu kha nang nam trong symbol table tinh, `dlsym` khong thay.

## 7. Rui ro

- Hook `sysctl`/`ptrace`/`dyld_*` la hook vao libsystem/dyld -> neu engine inline cua
  archive ghi de page dung chung, app co the chet ngay khi khoi dong. Thu tung tang:
  bat `UP_PTRACE` truoc, roi `UP_SYSCTL`, roi `UP_DYLD`.
- `UP_SCAN_PATCH` hook theo chuoi: mot chuoi co the duoc dung o nhieu ham, va ham
  detect co the khong phai ham tra bool. Chi dung sau khi doc log.
- Offset/hunter chi dung voi build dang chay; archive goc van patch cung 6 RVA o tren.
- Khong co gi o day dong vao server-side: K/D, toc do, vi tri van bi doi chieu.

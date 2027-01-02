# TIMA PKM patch (SM-J610F)

## Problem

After booting the custom kernel, Samsung SecurityLogAgent shows the notification
**"Unauthorized actions have been detected"** (`popup_reboot_kernel_modified`).

Relevant logs:

```text
TLC_TIMA_PKM_initialize: tima_pkm : /system/etc/tima/kern_sec_info3
TLC_TIMA_PKM_measure_kernel: TIMA: response ret = -1, result_ondemand = MSG=kern_modified;
PKMService: ...
TimaReceiver : Intent recieved = samsung.intent.action.knox.TIMA_NOTIFICATION
TimaReceiver : TIMA_STATUS=: 3
```

## Root cause

The check is **TIMA PKM** (Platform Kernel Measurement):

1. `/system/framework/services.jar` has `com.android.server.PKMService`, which
   starts a periodic timer and calls the JNI method
   `PKMService.timaCheckEvent(II)Ljava/lang/String;`.
2. That JNI method lives in `/system/lib/libandroid_servers.so` and calls
   `TIMA_PKM_initialize()` / `TIMA_PKM_measure_kernel()` from
   `/system/lib/libtlc_tima_pkm.so`.
3. `libtlc_tima_pkm.so` loads `/system/etc/tima/kern_sec_info3` and talks to the
   Trustonic TEE `tima_pkm` trustlet via the Samsung TLC HIDL service.
4. The trustlet measures the kernel against the stock kernel metadata. A custom
   kernel produces `MSG=kern_modified;`. `libtlc_tima_pkm.so` passes that
   result up, and `PKMService.displayEvent()` maps `kern_modified` to
   `TIMA_STATUS=3` and broadcasts `samsung.intent.action.knox.TIMA_NOTIFICATION`.
5. SecurityLogAgent's `TimaReceiver` receives `TIMA_STATUS=3` and posts the
   Security Notice.

The kernel `.config` already has `CONFIG_TIMA`, `CONFIG_TIMA_LKMAUTH`,
`CONFIG_TIMA_UEVENT`, `CONFIG_TIMA_RKP`, `CONFIG_PROCA`, and
`CONFIG_SECURITY_DEFEX` disabled. Those options only cover the kernel-side
module authentication/uevent pieces; they do **not** stop the trustlet-based
PKM measurement, which is why the notice still appears.

## Fix

Patch the PKM client library, `/system/lib/libtlc_tima_pkm.so`:

- Function `_Z27TIMA_PKM_measure_kernel_TLCP16tlc_tima_pkm_ctxP15tima_gen_resp_t`
  (`TIMA_PKM_measure_kernel_TLC`) at file offset `0x15f4`.
- The original 12-byte response-handling block compares the trustlet response
  status with `0x200` and on mismatch logs the result from the TEE.
- Replace it with code that clears `result_ondemand` (offset 16 of
  `tima_gen_resp_t`), forces the response status (offset 12) to `0`, and returns
  success with `r6 = 0`.

Original bytes (`e868b0f5007f19d10026d5e7`) are replaced with
`00262e61ee6000bf00bfd5e7`.

Result: `libandroid_servers.so` formats `TIMA_STATUS=0;` and `PKMService`
takes its success path without sending the TIMA broadcast. Other TIMA/TEE
services remain untouched.

## Files

- `stock/libtlc_tima_pkm.so` — stock library from the SM-J610F firmware
- `prebuilt/libtlc_tima_pkm.so` — patched library installed by the module
- `scripts/patch-libtlc-tima-pkm.py` — deterministic binary patch with hash/byte checks
- `scripts/build-patched-lib.sh` — regenerates `prebuilt/libtlc_tima_pkm.so`

The module's `TemplateModule/biometrics_fix_sm_j610f/TIMAPatch/post-fs-data.sh`
bind-mounts the patched library over `/system/lib/libtlc_tima_pkm.so`.

On this ROM `persist.sys.zygote.early=true` starts zygote early enough that
`system_server` can map the stock library just before the module's
`post-fs-data` hook runs. To avoid that race the hook restarts zygote once
after mounting the library, so `system_server` reloads the patched copy before
boot finishes. Verified on device: `service call pkm 1` now returns
`TIMA_STATUS=0;` instead of `TIMA_STATUS=-1;MSG=kern_modified;`.

## Build

```sh
SM-J610F-Biometrics/Misc/TIMAPatch/scripts/build-patched-lib.sh
SM-J610F-Biometrics/Build.sh
```

The module build copies `prebuilt/libtlc_tima_pkm.so` into
`modules/biometrics_fix_sm_j610f/TIMAPatch/`.

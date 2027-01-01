// On-device probe for the FingerprintHAL ABI.
//
// Mimics the parts of `vendor.samsung.hardware.biometrics.fingerprint@3.0-service`
// that load `/vendor/lib/hw/fingerprint.default.so`: dlopen, dlsym("HMI"),
// validate module metadata, module->methods->open(), and exercise the device
// methods and notify callback.
//
// Build (mock backend):
//   armv7a-linux-androideabi29-clang -O2 -o hal_probe tools/hal_probe.c -ldl
// Run:
//   hal_probe /data/local/tmp/fingerprint-mock.so

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct hw_module_t hw_module_t;
typedef struct hw_device_t hw_device_t;

typedef struct hw_module_methods_t {
    int (*open)(const hw_module_t *module, const char *id, hw_device_t **device);
} hw_module_methods_t;

struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    hw_module_methods_t *methods;
    void *dso;
    uint32_t reserved[25];
};

struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    hw_module_t *module;
    uint32_t reserved[12];
    int (*close)(hw_device_t *device);
};

typedef struct fingerprint_msg_t fingerprint_msg_t;

typedef struct fingerprint_device_t {
    hw_device_t common;
    void *notify_storage;
    int (*set_notify)(struct fingerprint_device_t *, void (*)(const fingerprint_msg_t *));
    uint64_t (*pre_enroll)(struct fingerprint_device_t *);
    int (*enroll)(struct fingerprint_device_t *, const void *hat, uint32_t gid, uint32_t timeout_sec);
    int (*post_enroll)(struct fingerprint_device_t *);
    uint64_t (*get_authenticator_id)(struct fingerprint_device_t *);
    int (*cancel)(struct fingerprint_device_t *);
    int (*enumerate)(struct fingerprint_device_t *);
    int (*remove)(struct fingerprint_device_t *, uint32_t gid, uint32_t fid);
    int (*set_active_group)(struct fingerprint_device_t *, uint32_t gid, const char *store_path);
    int (*authenticate)(struct fingerprint_device_t *, uint64_t operation_id, uint32_t gid);
    int (*request)(struct fingerprint_device_t *, uint32_t op, uint8_t *input, uint32_t in_len,
                   uint8_t *output, uint32_t out_len, uint32_t arg);
    uint32_t reserved_tail[4];
} fingerprint_device_t;

#define HARDWARE_MODULE_TAG 0x48574d54u
#define FINGERPRINT_DEVICE_TAG 0x48574454u

static int g_events = 0;
static int g_saw_enroll = 0;
static int g_saw_auth = 0;

static void notify_cb(const fingerprint_msg_t *msg) {
    if (!msg) return;
    g_events++;
    const int32_t *type = (const int32_t *)msg;
    const uint8_t *bytes = (const uint8_t *)msg;
    printf("notify type=%d\n", *type);
    if (*type == 3) {
        uint32_t gid, fid, rem;
        memcpy(&gid, bytes + 8, 4);
        memcpy(&fid, bytes + 12, 4);
        memcpy(&rem, bytes + 16, 4);
        printf("enroll gid=%u fid=%u remaining=%u\n", gid, fid, rem);
        g_saw_enroll = 1;
    } else if (*type == 5) {
        uint32_t gid, fid;
        memcpy(&gid, bytes + 8, 4);
        memcpy(&fid, bytes + 12, 4);
        printf("auth gid=%u fid=%u token_version=%u\n", gid, fid, bytes[16]);
        g_saw_auth = 1;
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s /path/to/fingerprint.default.so\n", argv[0]);
        return 2;
    }
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 3;
    }
    hw_module_t *module = (hw_module_t *)dlsym(handle, "HMI");
    if (!module) {
        fprintf(stderr, "dlsym(HMI) failed: %s\n", dlerror());
        return 4;
    }
    printf("HMI tag=0x%08x module_api=0x%04x hal_api=0x%04x id=%s name=%s\n",
           module->tag, module->module_api_version, module->hal_api_version, module->id,
           module->name);
    if (module->tag != HARDWARE_MODULE_TAG || module->module_api_version != 0x0300 ||
        module->hal_api_version != 0x0100 || strcmp(module->id, "fingerprint") != 0 ||
        !module->methods || !module->methods->open) {
        fprintf(stderr, "module metadata mismatch\n");
        return 5;
    }

    hw_device_t *common = NULL;
    int rc = module->methods->open(module, "fingerprint", &common);
    if (rc != 0 || !common) {
        fprintf(stderr, "open failed: %d\n", rc);
        return 6;
    }
    fingerprint_device_t *dev = (fingerprint_device_t *)common;
    printf("device tag=0x%08x version=0x%x\n", dev->common.tag, dev->common.version);
    if (dev->common.tag != FINGERPRINT_DEVICE_TAG || dev->common.version != 0x300 ||
        dev->common.module != module) {
        fprintf(stderr, "device metadata mismatch\n");
        return 7;
    }

    rc = dev->set_notify(dev, notify_cb);
    if (rc != 0) {
        fprintf(stderr, "set_notify failed: %d\n", rc);
        return 8;
    }

    uint64_t challenge = dev->pre_enroll(dev);
    printf("pre_enroll=%llu\n", (unsigned long long)challenge);
    rc = dev->set_active_group(dev, 0, "/data/local/tmp/fp-probe");
    if (rc != 0) {
        fprintf(stderr, "set_active_group failed: %d\n", rc);
        return 9;
    }

    uint8_t hat[69];
    memset(hat, 0, sizeof(hat));
    rc = dev->enroll(dev, hat, 0, 30);
    if (rc != 0) {
        fprintf(stderr, "enroll failed: %d\n", rc);
        return 10;
    }

    rc = dev->authenticate(dev, 42, 0);
    if (rc != 0) {
        fprintf(stderr, "authenticate failed: %d\n", rc);
        return 11;
    }

    uint8_t in[4] = {1, 2, 3, 4};
    uint8_t out[8] = {0};
    rc = dev->request(dev, 1, in, sizeof(in), out, sizeof(out), 9);
    if (rc != 4 || memcmp(in, out, 4) != 0) {
        fprintf(stderr, "request failed: rc=%d\n", rc);
        return 12;
    }

    if (!g_saw_enroll || !g_saw_auth) {
        fprintf(stderr, "missing expected notify events (events=%d enroll=%d auth=%d)\n",
                g_events, g_saw_enroll, g_saw_auth);
        return 13;
    }

    rc = dev->common.close(common);
    if (rc != 0) {
        fprintf(stderr, "close failed: %d\n", rc);
        return 14;
    }
    dlclose(handle);
    printf("HAL probe OK (events=%d)\n", g_events);
    return 0;
}

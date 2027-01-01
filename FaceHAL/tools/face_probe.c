// On-device probe for the FaceHAL ABI.
//
// Mimics the parts of `/system/bin/faced` that load `face.default.so`:
// dlopen, dlsym("HMI"), validate module metadata, module->methods->open(),
// call set_notify() (and verify the stored callback at +0x40), then drive the
// enrollment and authentication state machine through processFrontImage().
//
// Build: scripts/build-probe.sh
// Run:   face_probe /data/local/tmp/face-mock.so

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

typedef struct face_msg_t face_msg_t;
typedef void (*face_notify_t)(const face_msg_t *msg);

typedef struct face_device_t {
    hw_device_t common;
    face_notify_t notify_storage;
    int (*set_notify)(struct face_device_t *, face_notify_t);
    uint64_t (*pre_enroll)(struct face_device_t *);
    int (*enroll)(struct face_device_t *, const void *hat, uint32_t gid,
                  uint32_t timeout_sec, uint32_t flag);
    int (*post_enroll)(struct face_device_t *);
    uint64_t (*get_auth_token_id)(struct face_device_t *);
    int (*cancel)(struct face_device_t *);
    int (*enumerate)(struct face_device_t *);
    int (*cancel_enumeration)(struct face_device_t *);
    int (*remove)(struct face_device_t *, uint32_t gid, uint32_t fid);
    int (*set_active_group)(struct face_device_t *, uint32_t gid, const char *store_path);
    int (*authenticate)(struct face_device_t *, uint64_t operation_id, uint32_t gid,
                        uint32_t secure_level, const uint8_t *data, uint32_t data_len);
    int (*request)(struct face_device_t *, uint32_t cmd, uint8_t *input, uint32_t in_len,
                   uint8_t *output, uint32_t out_len, uint32_t arg);
    int (*process_front_image)(struct face_device_t *, const uint8_t *data, int data_len,
                               int width, int height, int rotation, int format);
    uint32_t reserved_tail[4];
} face_device_t;

// face_msg_t is 0x60 bytes on 32-bit ARM. We only read the fields we need.
typedef struct face_msg_packed {
    int32_t type;
    int32_t reserved;
    union {
        uint32_t error;
        uint32_t acquired_info;
        struct {
            uint32_t gid;
            uint32_t fid;
            uint32_t progress;
            uint32_t reserved;
            uint64_t timestamp;
        } enrolling;
        struct {
            uint32_t gid;
            uint32_t fid;
        } removed;
        struct {
            uint32_t gid;
            uint32_t fid;
            uint8_t token[69];
            uint8_t padding[3];
            const uint8_t *wrapped_object;
            uint32_t wrapped_object_length;
        } authenticated;
        uint32_t broadcast_event;
        struct {
            uint32_t gid;
            uint32_t fid;
            uint32_t remaining;
        } enumerated;
    } data;
} face_msg_packed_t;

#define HARDWARE_MODULE_TAG 0x48574d54u
#define FACE_DEVICE_TAG 0x48574454u

static int g_events = 0;
static int g_saw_enroll = 0;
static int g_saw_auth = 0;

static void notify_cb(const face_msg_t *raw) {
    const face_msg_packed_t *msg = (const face_msg_packed_t *)raw;
    if (!msg) return;
    g_events++;
    printf("notify type=%d\n", msg->type);
    if (msg->type == 3) {
        printf("enroll gid=%u fid=%u progress=%u timestamp=%llu\n",
               msg->data.enrolling.gid, msg->data.enrolling.fid,
               msg->data.enrolling.progress,
               (unsigned long long)msg->data.enrolling.timestamp);
        if (msg->data.enrolling.gid == 0 && msg->data.enrolling.fid == 1 &&
            msg->data.enrolling.progress == 100) {
            g_saw_enroll = 1;
        }
    } else if (msg->type == 5) {
        const uint8_t *token = msg->data.authenticated.token;
        uint64_t challenge = 0;
        for (int i = 1; i <= 8; i++) {
            challenge = (challenge << 8) | token[i];
        }
        printf("auth gid=%u fid=%u token_version=%u challenge=%llu wrapped_len=%u\n",
               msg->data.authenticated.gid, msg->data.authenticated.fid, token[0],
               (unsigned long long)challenge,
               msg->data.authenticated.wrapped_object_length);
        if (msg->data.authenticated.gid == 0 && msg->data.authenticated.fid == 1 &&
            challenge == 42 && msg->data.authenticated.wrapped_object_length == 12 &&
            msg->data.authenticated.wrapped_object != NULL &&
            memcmp(msg->data.authenticated.wrapped_object, "mock-wrapped", 12) == 0) {
            g_saw_auth = 1;
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s /path/to/face.default.so\n", argv[0]);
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
    if (module->tag != HARDWARE_MODULE_TAG || module->module_api_version != 0x0200 ||
        module->hal_api_version != 0x0100 || strcmp(module->id, "face") != 0 ||
        !module->methods || !module->methods->open) {
        fprintf(stderr, "module metadata mismatch\n");
        return 5;
    }

    hw_device_t *common = NULL;
    int rc = module->methods->open(module, NULL, &common);
    if (rc != 0 || !common) {
        fprintf(stderr, "open failed: %d\n", rc);
        return 6;
    }
    face_device_t *dev = (face_device_t *)common;
    printf("device tag=0x%08x version=0x%x\n", dev->common.tag, dev->common.version);
    if (dev->common.tag != FACE_DEVICE_TAG || dev->common.version != 0x200 ||
        dev->common.module != module) {
        fprintf(stderr, "device metadata mismatch\n");
        return 7;
    }
    if (sizeof(face_msg_packed_t) != 0x60) {
        fprintf(stderr, "probe msg layout size mismatch: %zu\n", sizeof(face_msg_packed_t));
        return 8;
    }

    rc = dev->set_notify(dev, notify_cb);
    if (rc != 0) {
        fprintf(stderr, "set_notify failed: %d\n", rc);
        return 9;
    }
    if (dev->notify_storage != notify_cb) {
        fprintf(stderr, "notify callback storage mismatch\n");
        return 10;
    }

    uint64_t challenge = dev->pre_enroll(dev);
    printf("pre_enroll=%llu\n", (unsigned long long)challenge);
    if (challenge == 0) {
        fprintf(stderr, "pre_enroll returned zero challenge\n");
        return 11;
    }

    rc = dev->set_active_group(dev, 0, "/data/local/tmp/face-probe");
    if (rc != 0) {
        fprintf(stderr, "set_active_group failed: %d\n", rc);
        return 12;
    }

    uint8_t hat[69];
    memset(hat, 0, sizeof(hat));
    rc = dev->enroll(dev, hat, 0, 30, 0);
    if (rc != 0) {
        fprintf(stderr, "enroll failed: %d\n", rc);
        return 13;
    }

    uint8_t image[64];
    memset(image, 0x5a, sizeof(image));
    rc = dev->process_front_image(dev, image, sizeof(image), 640, 480, 0, 0);
    if (rc != 0) {
        fprintf(stderr, "process_front_image(enroll) failed: %d\n", rc);
        return 14;
    }
    if (!g_saw_enroll) {
        fprintf(stderr, "missing enroll notification\n");
        return 15;
    }

    uint8_t auth_data[4] = {1, 2, 3, 4};
    rc = dev->authenticate(dev, 42, 0, 0, auth_data, sizeof(auth_data));
    if (rc != 0) {
        fprintf(stderr, "authenticate failed: %d\n", rc);
        return 16;
    }
    rc = dev->process_front_image(dev, image, sizeof(image), 640, 480, 0, 0);
    if (rc != 0) {
        fprintf(stderr, "process_front_image(auth) failed: %d\n", rc);
        return 17;
    }
    if (!g_saw_auth) {
        fprintf(stderr, "missing authentication notification\n");
        return 18;
    }

    rc = dev->enumerate(dev);
    if (rc != 0) {
        fprintf(stderr, "enumerate failed: %d\n", rc);
        return 19;
    }
    rc = dev->cancel_enumeration(dev);
    if (rc != 0) {
        fprintf(stderr, "cancel_enumeration failed: %d\n", rc);
        return 20;
    }

    uint8_t in[4] = {1, 2, 3, 4};
    uint8_t out[8] = {0};
    rc = dev->request(dev, 0x0b, in, sizeof(in), out, sizeof(out), 9);
    if (rc != 4 || memcmp(in, out, 4) != 0) {
        fprintf(stderr, "request failed: rc=%d\n", rc);
        return 21;
    }

    rc = dev->cancel(dev);
    if (rc != 0) {
        fprintf(stderr, "cancel failed: %d\n", rc);
        return 22;
    }

    rc = dev->common.close(common);
    if (rc != 0) {
        fprintf(stderr, "close failed: %d\n", rc);
        return 23;
    }
    dlclose(handle);
    printf("FACE HAL probe OK (events=%d)\n", g_events);
    return 0;
}

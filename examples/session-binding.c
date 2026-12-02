/* Thin Confido binding consumer: no protocol or cryptographic implementation.
 * Build/run instructions: docs/protocols/session-binding.md. */
#include "libconfido.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned char *read_input(const char *path, size_t limit, size_t *size) {
    FILE *file = fopen(path, "rb");
    if (!file) return NULL;
    unsigned char *bytes = malloc(limit + 1);
    if (!bytes) { fclose(file); return NULL; }
    *size = fread(bytes, 1, limit + 1, file);
    int failed = ferror(file) || *size > limit;
    fclose(file);
    if (failed) { free(bytes); return NULL; }
    return bytes;
}
int main(int argc, char **argv) {
    if (argc != 3 || confido_binding_abi_version() != 1) return 1;
    size_t config_size = 0, request_size = 0, result_size = 0;
    unsigned char *config = read_input(argv[1], 4096, &config_size);
    unsigned char *request = read_input(argv[2], 1048576, &request_size);
    if (!config || !request) { free(config); free(request); return 1; }
    uint64_t handle = 0;
    unsigned char *result = NULL;
    uint32_t status = confido_binding_v1_new(config, config_size, &handle);
    free(config);
    if (!status) status = confido_binding_v1_prepare(handle, request, request_size, &result, &result_size);
    free(request);
    if (!status && fwrite(result, 1, result_size, stdout) != result_size) status = 13;
    confido_binding_v1_buffer_free(result);
    confido_binding_v1_close(handle);
    return status ? 1 : 0;
}

#include <mbedtls/gcm.h>

void strong_gcm(mbedtls_gcm_context *ctx) {
    mbedtls_gcm_init(ctx);
    mbedtls_gcm_free(ctx);
}

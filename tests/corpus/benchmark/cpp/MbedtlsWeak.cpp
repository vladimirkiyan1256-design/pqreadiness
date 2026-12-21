#include <mbedtls/rsa.h>

void weak_rsa(mbedtls_rsa_context *ctx) {
    mbedtls_rsa_init(ctx, MBEDTLS_RSA_PKCS_V15, 0);
}

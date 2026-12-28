#include <openssl/evp.h>

void weak_digest(EVP_MD_CTX *ctx, unsigned int *length, unsigned char *out) {
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_DigestFinal_ex(ctx, out, length);
}

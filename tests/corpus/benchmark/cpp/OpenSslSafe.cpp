#include <openssl/evp.h>
#include <openssl/rand.h>

int random_key(unsigned char *out, int length) {
    return RAND_bytes(out, length);
}

const EVP_CIPHER *strong_cipher() {
    return EVP_aes_256_gcm();
}

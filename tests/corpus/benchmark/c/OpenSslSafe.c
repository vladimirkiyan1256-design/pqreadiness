#include <openssl/rand.h>

int random_key(unsigned char *out, int length) {
    return RAND_bytes(out, length);
}

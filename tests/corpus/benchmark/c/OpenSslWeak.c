#include <openssl/des.h>
#include <openssl/md5.h>

void weak_hash(const unsigned char *in, unsigned char *out) {
    MD5(in, 16, out);
}

void weak_cipher(DES_key_schedule *ks) {
    DES_set_key_unchecked((const_DES_cblock *)0, ks);
}

use md5::Md5;
use sha1::Sha1;

pub fn weak_digest(data: &[u8]) -> Vec<u8> {
    let mut md5_hash = Md5::new();
    md5_hash.update(data);
    let mut sha1_hash = Sha1::new();
    sha1_hash.update(data);
    md5_hash.finalize().to_vec()
}

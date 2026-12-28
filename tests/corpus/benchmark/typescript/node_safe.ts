import * as crypto from "crypto";

export function newNonce(): Buffer {
  return crypto.randomBytes(12);
}

export function deriveKey(password: string, salt: Buffer): Buffer {
  return crypto.scryptSync(password, salt, 32);
}

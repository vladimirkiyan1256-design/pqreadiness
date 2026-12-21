import * as crypto from "crypto";

export function weakDigest(data: string): string {
  return crypto.createHash("sha1").update(data).digest("hex");
}

const crypto = require("crypto");

function newNonce() {
  return crypto.randomBytes(12);
}

function tagsEqual(left, right) {
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

module.exports = { newNonce, tagsEqual };

// client/src/crypto-utils.js
// Browser-side helpers using SubtleCrypto

export function ab2b64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
export function b642ab(b64) {
  const str = atob(b64);
  const u8 = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) u8[i] = str.charCodeAt(i);
  return u8.buffer;
}

export function spkiToPem(spki) {
  const b64 = ab2b64(spki);
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----`;
  return pem;
}
export function pkcs8ToPem(pkcs8) {
  const b64 = ab2b64(pkcs8);
  const pem = `-----BEGIN PRIVATE KEY-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END PRIVATE KEY-----`;
  return pem;
}

export async function generateKeyPair() {
  const wrapKeyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["wrapKey", "unwrapKey"]
  );

  const signKeyPair = await crypto.subtle.generateKey(
    {
      name: "RSA-PSS",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"]
  );

  return { wrapKeyPair, signKeyPair };
}

export async function exportPublicKeysToPem(wrapPublicKey, signPublicKey) {
  const spki1 = await crypto.subtle.exportKey("spki", wrapPublicKey);
  const spki2 = await crypto.subtle.exportKey("spki", signPublicKey);
  return {
    wrapPublicPem: spkiToPem(spki1),
    signPublicPem: spkiToPem(spki2),
  };
}

export async function exportPrivateKeysToPem(wrapPrivateKey, signPrivateKey) {
  const pkcs8_1 = await crypto.subtle.exportKey("pkcs8", wrapPrivateKey);
  const pkcs8_2 = await crypto.subtle.exportKey("pkcs8", signPrivateKey);
  return {
    wrapPrivatePem: pkcs8ToPem(pkcs8_1),
    signPrivatePem: pkcs8ToPem(pkcs8_2),
  };
}

export async function importPublicKeyPem(pem, algorithm) {
  const b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replace(/\s+/g, "");
  const ab = b642ab(b64);
  return crypto.subtle.importKey("spki", ab, { name: algorithm, hash: "SHA-256" }, true, algorithm === "RSA-OAEP" ? ["encrypt"] : ["verify"]);
}

export async function importPrivateKeyPem(pem, algorithm) {
  const b64 = pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replace(/\s+/g, "");
  const ab = b642ab(b64);
  return crypto.subtle.importKey("pkcs8", ab, { name: algorithm, hash: "SHA-256" }, true, algorithm === "RSA-OAEP" ? ["decrypt", "unwrapKey"] : ["sign"]);
}

export async function generateAesKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function encryptAesGcm(key, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder().encode(plaintext);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc);
  return { ciphertext: ct, iv: iv.buffer };
}
export async function decryptAesGcm(key, ivBuf, ciphertextBuf) {
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: ivBuf }, key, ciphertextBuf);
}

export async function wrapAesKey(aesKey, recipientPublicKey) {
  const wrapped = await crypto.subtle.wrapKey("raw", aesKey, recipientPublicKey, { name: "RSA-OAEP" });
  return wrapped;
}
export async function unwrapAesKey(wrappedKeyBuf, localPrivateKey) {
  const key = await crypto.subtle.unwrapKey("raw", wrappedKeyBuf, localPrivateKey, { name: "RSA-OAEP" }, { name: "AES-GCM", length: 256 }, true, ["decrypt"]);
  return key;
}

export async function signData(signPrivateKey, partsArrayBuffers) {
  const concat = concatBuffers(partsArrayBuffers);
  const signature = await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, signPrivateKey, concat);
  return signature;
}
export async function verifySignature(signPublicKey, partsArrayBuffers, signature) {
  const concat = concatBuffers(partsArrayBuffers);
  const ok = await crypto.subtle.verify({ name: "RSA-PSS", saltLength: 32 }, signPublicKey, signature, concat);
  return ok;
}

function concatBuffers(arr) {
  let total = 0;
  arr.forEach(a => total += a.byteLength);
  const out = new Uint8Array(total);
  let offset = 0;
  arr.forEach(a => {
    out.set(new Uint8Array(a), offset);
    offset += a.byteLength;
  });
  return out.buffer;
}

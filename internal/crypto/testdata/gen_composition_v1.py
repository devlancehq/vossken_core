# Independent generator for Vossken crypto composition vectors.
# Argon2id: OpenSSL CLI. HKDF: Python hmac. XChaCha20-Poly1305: pure Python
# below, self-checked against draft-irtf-cfrg-xchacha-03 A.3.1 first.
import hashlib, hmac, json, struct, subprocess, sys

M32 = 0xFFFFFFFF
def rotl(v, c): return ((v << c) & M32) | (v >> (32 - c))
def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rotl(s[b] ^ s[c], 7)
def rounds(s):
    for _ in range(10):
        qr(s,0,4,8,12); qr(s,1,5,9,13); qr(s,2,6,10,14); qr(s,3,7,11,15)
        qr(s,0,5,10,15); qr(s,1,6,11,12); qr(s,2,7,8,13); qr(s,3,4,9,14)
CONST = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
def hchacha(key, n16):
    s = CONST + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", n16))
    rounds(s)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))
def chacha_block(key, counter, nonce12):
    init = CONST + list(struct.unpack("<8I", key)) + [counter] + list(struct.unpack("<3I", nonce12))
    s = init[:]; rounds(s)
    return struct.pack("<16I", *[(a + b) & M32 for a, b in zip(s, init)])
def chacha_xor(key, counter, nonce12, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha_block(key, counter + i // 64, nonce12)
        out += bytes(x ^ y for x, y in zip(data[i:i+64], ks))
    return bytes(out)
def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], "little"); p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i+16] + b"\x01", "little")) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")
def pad16(b): return b"\x00" * (-len(b) % 16)
def xchacha_seal(key, nonce24, pt, ad):
    sub = hchacha(key, nonce24[:16]); n12 = b"\x00" * 4 + nonce24[16:]
    otk = chacha_block(sub, 0, n12)[:32]
    ct = chacha_xor(sub, 1, n12, pt)
    mac = ad + pad16(ad) + ct + pad16(ct) + struct.pack("<QQ", len(ad), len(ct))
    return ct + poly1305(otk, mac)

# Self-check against draft-irtf-cfrg-xchacha-03 A.3.1.
H = bytes.fromhex
want = H("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e" "c0875924c1c7987947deafd8780acf49")
got = xchacha_seal(H("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
                   H("404142434445464748494a4b4c4d4e4f5051525354555657"),
                   b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
                   H("50515253c0c1c2c3c4c5c6c7"))
assert got == want, "XChaCha self-check failed"

def hkdf(ikm, salt, info, L=32):
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:L]
def argon2id(pw, salt, t, m, p):
    r = subprocess.run(["openssl", "kdf", "-keylen", "32", "-kdfopt", "hexpass:" + pw.hex(),
        "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", f"iter:{t}", "-kdfopt", f"memcost:{m}",
        "-kdfopt", f"lanes:{p}", "ARGON2ID"], capture_output=True, text=True, check=True)
    return H(r.stdout.strip().replace(":", ""))
def blob(key, nonce, pt, aad):
    return b"\x01" + nonce + xchacha_seal(key, nonce, pt, b"\x01" + aad.encode())

password = "correct horse battery staple".encode()
salt = H("5f1e2d3c4b5a69788796a5b4c3d2e1f0")
t, m, p = 3, 65536, 4
secret_key = H("8f3a1c55e09b7d2246aa19c0f3b8e571")
vault_id = "0123456789abcdef0123456789abcdef"
record_id = "fedcba9876543210fedcba9876543210"
device_id = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
account_key = H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
item_key = H("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
n1 = H("101112131415161718191a1b1c1d1e1f2021222324252627")
n2 = H("303132333435363738393a3b3c3d3e3f4041424344454647")
n3 = H("505152535455565758595a5b5c5d5e5f6061626364656667")
vv = '{"%s":1}' % device_id
at = "2026-11-25T10:00:00.123456789Z"
record_pt = b'{"schema":1,"kind":"item","name":"Example","folderId":null,"createdAt":"2026-11-25T10:00:00Z","fields":[{"id":"f1","kind":"password","label":"Password","value":"hunter2","hidden":true}]}'

pw_key = argon2id(password, salt, t, m, p)
master = hkdf(pw_key + secret_key, salt, b"vault/master/v1")
wrap = hkdf(master, b"", b"vault/wrap/v1")
aad_acct = f"vault:{vault_id}|account-key|v1"
aad_item = f"vault:{vault_id}|item-key|{record_id}|v1"
aad_rec = f"vault:{vault_id}|item|{record_id}|ver:{vv}|del:false|at:{at}|by:{device_id}|v1"

out = {
  "_comment": "SYNTHETIC TEST DATA — no real secrets: fixed public inputs / throwaway test vault. Pinned Vossken v1 composition vectors. Generated independently of the Go code "
              "(OpenSSL Argon2id, Python hmac HKDF, pure-Python XChaCha20-Poly1305 checked against "
              "draft-irtf-cfrg-xchacha-03 A.3.1). Never regenerate from the Go code.",
  "password": password.decode(), "salt": salt.hex(),
  "kdf": {"alg": "argon2id", "time": t, "memoryKiB": m, "threads": p},
  "secretKey": secret_key.hex(), "secretKeyDisplay": "V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512",
  "pwKey": pw_key.hex(), "masterKey": master.hex(), "wrappingKey": wrap.hex(),
  "vaultId": vault_id, "recordId": record_id, "deviceId": device_id,
  "versionVector": vv, "modifiedAt": at, "deleted": False,
  "accountKey": account_key.hex(), "itemKey": item_key.hex(),
  "accountKeyAAD": aad_acct, "itemKeyAAD": aad_item, "recordAAD": aad_rec,
  "accountKeyNonce": n1.hex(), "itemKeyNonce": n2.hex(), "recordNonce": n3.hex(),
  "recordPlaintext": record_pt.decode(),
  "wrappedAccountKey": blob(wrap, n1, account_key, aad_acct).hex(),
  "wrappedItemKey": blob(account_key, n2, item_key, aad_item).hex(),
  "recordBlob": blob(item_key, n3, record_pt, aad_rec).hex(),
}
json.dump(out, sys.stdout, indent=2); print()

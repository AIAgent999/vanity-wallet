#!/usr/bin/env python3
"""Vanity EVM wallet generator.

Batch-generates EVM (secp256k1) wallets and keeps the ones whose address
matches a pattern you choose (prefix / suffix / contains). One address works
on Ethereum, BSC, Base, Polygon and every other EVM chain.

Usage:
  python vanity.py --prefix 88888
  python vanity.py --suffix 888 --count 3
  python vanity.py --prefix 666 --suffix 888
  python vanity.py --contains 5201314
  python vanity.py --mnemonic --prefix 8888     # 12-word mnemonic wallets

Found wallets are appended to found.txt (address + private key,
plus the mnemonic in --mnemonic mode).
Treat found.txt like cash: anyone who reads it owns the wallet.
"""
import argparse, hashlib, hmac as hmac_mod, os, sys, time
import coincurve
from Crypto.Hash import keccak

GROUP_ORDER = int.from_bytes(coincurve.utils.GROUP_ORDER, "big")
HARDENED = 0x80000000

def address_of(priv: coincurve.PrivateKey) -> str:
    pub = priv.public_key.format(compressed=False)[1:]  # 64 bytes X||Y
    k = keccak.new(digest_bits=256)
    k.update(pub)
    return "0x" + k.digest()[-20:].hex()

def ckd_priv(key: bytes, chain: bytes, index: int) -> tuple[bytes, bytes]:
    """One BIP32 private child derivation step."""
    if index >= HARDENED:
        data = b"\x00" + key + index.to_bytes(4, "big")
    else:
        pub = coincurve.PrivateKey(key).public_key.format(compressed=True)
        data = pub + index.to_bytes(4, "big")
    digest = hmac_mod.new(chain, data, hashlib.sha512).digest()
    child = (int.from_bytes(key, "big") + int.from_bytes(digest[:32], "big")) % GROUP_ORDER
    return child.to_bytes(32, "big"), digest[32:]

def mnemonic_account_key(words: str) -> bytes:
    """BIP39 seed -> BIP32 derive m/44'/60'/0'/0/0 -> private key bytes."""
    from mnemonic import Mnemonic
    seed = Mnemonic.to_seed(words, passphrase="")
    digest = hmac_mod.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    key, chain = digest[:32], digest[32:]
    for index in (44 + HARDENED, 60 + HARDENED, 0 + HARDENED, 0, 0):
        key, chain = ckd_priv(key, chain, index)
    return key

def main():
    ap = argparse.ArgumentParser(description="Vanity EVM wallet generator")
    ap.add_argument("--prefix", default="", help="address (after 0x) must start with these hex chars")
    ap.add_argument("--suffix", default="", help="address must end with these hex chars")
    ap.add_argument("--contains", default="", help="address must contain this hex string")
    ap.add_argument("--count", type=int, default=1, help="how many matches to find")
    ap.add_argument("--mnemonic", action="store_true",
                    help="generate BIP39 12-word mnemonic wallets (path m/44'/60'/0'/0/0) instead of raw private keys; slower")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "found.txt"))
    args = ap.parse_args()

    for name in ("prefix", "suffix", "contains"):
        v = getattr(args, name).lower()
        if v and any(c not in "0123456789abcdef" for c in v):
            sys.exit(f"--{name} can only use hex characters 0-9 a-f, got: {v!r}")
        setattr(args, name, v)
    if not (args.prefix or args.suffix or args.contains):
        sys.exit("give at least one of --prefix / --suffix / --contains")

    # correctness self-test: private key 1 -> known address
    assert address_of(coincurve.PrivateKey((1).to_bytes(32, "big"))) == \
        "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", "self-test failed"
    if args.mnemonic:
        # BIP39/BIP32 test vector: "abandon" x11 + "about", path m/44'/60'/0'/0/0
        test_words = " ".join(["abandon"] * 11 + ["about"])
        assert address_of(coincurve.PrivateKey(mnemonic_account_key(test_words))) == \
            "0x9858effd232b4033e47d90003d41ec34ecaeda94", "mnemonic self-test failed"

    space = 16 ** (len(args.prefix) + len(args.suffix))
    print(f"pattern: prefix={args.prefix or '-'} suffix={args.suffix or '-'} "
          f"contains={args.contains or '-'}  target hits={args.count}"
          f"{'  mode=mnemonic(12 words)' if args.mnemonic else ''}", flush=True)
    if space > 1:
        print(f"expected tries per hit: ~{space:,}", flush=True)

    mnemo = None
    if args.mnemonic:
        from mnemonic import Mnemonic
        mnemo = Mnemonic("english")
    secret = int.from_bytes(os.urandom(32), "big") % (GROUP_ORDER - 1) + 1
    tried = 0
    hits = 0
    t0 = time.time()
    last_report = t0
    while hits < args.count:
        words = None
        if args.mnemonic:
            words = mnemo.generate(strength=128)
            secret = int.from_bytes(mnemonic_account_key(words), "big")
        priv = coincurve.PrivateKey(secret.to_bytes(32, "big"))
        addr = address_of(priv)
        body = addr[2:]
        tried += 1
        if (body.startswith(args.prefix) and body.endswith(args.suffix)
                and (not args.contains or args.contains in body)):
            hits += 1
            line = f"address: {addr}\nprivate_key: 0x{secret:064x}\n"
            if words:
                line += f"mnemonic: {words}\nderivation_path: m/44'/60'/0'/0/0\n"
            line += "---\n"
            with open(args.out, "a") as f:
                f.write(line)
            os.chmod(args.out, 0o600)
            elapsed = time.time() - t0
            print(f"HIT #{hits}: {addr}  (after {tried:,} tries, {elapsed:.1f}s, "
                  f"{tried/elapsed:,.0f} addr/s) -> saved to {args.out}", flush=True)
        now = time.time()
        if now - last_report >= 5:
            rate = tried / (now - t0)
            eta = ""
            if space > 1 and rate > 0:
                eta = f", ETA next hit ~{space/rate/60:.1f} min"
            print(f"  ... {tried:,} tried, {rate:,.0f} addr/s{eta}", flush=True)
            last_report = now
        if not args.mnemonic:
            secret += 1
            if secret >= GROUP_ORDER:
                secret = 1

if __name__ == "__main__":
    main()

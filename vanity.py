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
  python vanity.py --prefix 88888 --balance     # also query the found wallet's balances
  python vanity.py --check 0xYourAddress        # only query an address's balances
  python vanity.py --check-file my_wallets.txt  # batch-query addresses listed in a file
  python vanity.py --bulk 1000                  # bulk-generate 1000 wallets, save all keys
  python vanity.py --bulk 100 --mnemonic        # bulk-generate 100 mnemonic wallets

Found wallets are appended to found.txt (address + private key,
plus the mnemonic in --mnemonic mode).
Treat found.txt like cash: anyone who reads it owns the wallet.
"""
import argparse, hashlib, hmac as hmac_mod, json, os, sys, time
import urllib.request
import coincurve
from Crypto.Hash import keccak

# Native-coin balance endpoints per chain (public RPCs, read-only eth_getBalance)
CHAIN_RPCS = {
    "BSC":      (["https://bsc-dataseed.bnbchain.org", "https://bsc-dataseed1.bnbchain.org"], "BNB"),
    "Ethereum": (["https://ethereum.publicnode.com", "https://eth.llamarpc.com"], "ETH"),
    "Base":     (["https://mainnet.base.org", "https://base.publicnode.com"], "ETH"),
    "Polygon":  (["https://polygon-rpc.com", "https://polygon.publicnode.com"], "POL"),
}

def query_balances(addr: str) -> dict:
    """Return {chain: balance_float or None} for the native coin. None = query failed."""
    out = {}
    for chain, (urls, _sym) in CHAIN_RPCS.items():
        value = None
        for url in urls:
            try:
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance",
                                   "params": [addr, "latest"]}).encode()
                req = urllib.request.Request(url, data=body,
                                             headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=8) as r:
                    value = int(json.load(r)["result"], 16) / 1e18
                break
            except Exception:
                continue
        out[chain] = value
    return out

def format_balances(addr: str) -> str:
    parts = []
    for chain, bal in query_balances(addr).items():
        sym = CHAIN_RPCS[chain][1]
        parts.append(f"{chain}: {'query failed' if bal is None else f'{bal:.6f} {sym}'}")
    return " | ".join(parts)

def batch_balances(addrs: list, chain: str) -> list:
    """Batch eth_getBalance for many addresses on one chain (one JSON-RPC batch call).
    Returns a list of floats / None aligned with addrs; None entries = query failed."""
    urls, _sym = CHAIN_RPCS[chain]
    for url in urls:
        try:
            payload = [{"jsonrpc": "2.0", "id": i, "method": "eth_getBalance",
                        "params": [a, "latest"]} for i, a in enumerate(addrs)]
            req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as r:
                resp = json.load(r)
            out = [None] * len(addrs)
            for item in resp:
                if "result" in item:
                    out[item["id"]] = int(item["result"], 16) / 1e18
            return out
        except Exception:
            continue
    return [None] * len(addrs)

def check_file(path: str):
    addrs = []
    with open(path) as f:
        for raw in f:
            a = raw.strip()
            if not a or a.startswith("#"):
                continue
            if a.startswith("0x") and len(a) == 42:
                addrs.append(a)
            else:
                print(f"skip invalid line: {a}")
    if not addrs:
        sys.exit("no valid addresses in file")
    print(f"{len(addrs)} address(es)\n")
    per_chain = {chain: batch_balances(addrs, chain) for chain in CHAIN_RPCS}
    nonzero = 0
    for i, a in enumerate(addrs):
        cells = []
        for chain, (_urls, sym) in CHAIN_RPCS.items():
            bal = per_chain[chain][i]
            if bal is None:
                cells.append(f"{chain}: query failed")
            else:
                cells.append(f"{chain}: {bal:.6f} {sym}")
                if bal > 0:
                    nonzero += 1
        print(f"{a}\n  {' | '.join(cells)}")
    print(f"\nnon-zero balances: {nonzero}")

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
    ap.add_argument("--balance", action="store_true",
                    help="when a matching wallet is found, also query its native-coin balance on BSC/Ethereum/Base/Polygon and save it with the wallet")
    ap.add_argument("--check", metavar="ADDRESS",
                    help="only query this address's balances on BSC/Ethereum/Base/Polygon, then exit")
    ap.add_argument("--check-file", metavar="FILE",
                    help="query balances for every address listed in FILE (one 0x address per line), then exit")
    ap.add_argument("--bulk", type=int, metavar="N",
                    help="bulk mode: generate N wallets (no pattern) and save ALL of them (address + private key, plus mnemonic with --mnemonic) to the output file")
    args = ap.parse_args()

    if args.bulk:
        if args.bulk < 1:
            sys.exit("--bulk needs N >= 1")
        mnemo_b = None
        if args.mnemonic:
            from mnemonic import Mnemonic
            mnemo_b = Mnemonic("english")
        t0 = time.time()
        with open(args.out, "a") as f:
            for i in range(1, args.bulk + 1):
                if mnemo_b:
                    words_b = mnemo_b.generate(strength=128)
                    secret_b = int.from_bytes(mnemonic_account_key(words_b), "big")
                else:
                    words_b = None
                    secret_b = int.from_bytes(os.urandom(32), "big") % (GROUP_ORDER - 1) + 1
                addr_b = address_of(coincurve.PrivateKey(secret_b.to_bytes(32, "big")))
                f.write(f"address: {addr_b}\nprivate_key: 0x{secret_b:064x}\n")
                if words_b:
                    f.write(f"mnemonic: {words_b}\nderivation_path: m/44'/60'/0'/0/0\n")
                f.write("---\n")
                if i % 100 == 0 or i == args.bulk:
                    print(f"  {i:,}/{args.bulk:,} generated ({i/(time.time()-t0):,.0f}/s)", flush=True)
        os.chmod(args.out, 0o600)
        print(f"done: {args.bulk:,} wallets saved to {args.out} in {time.time()-t0:.1f}s")
        return

    if args.check:
        if not (args.check.startswith("0x") and len(args.check) == 42):
            sys.exit("--check needs a full 0x address (42 chars)")
        print(f"{args.check}\n  {format_balances(args.check)}")
        return
    if args.check_file:
        check_file(args.check_file)
        return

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
            if args.balance:
                bal = format_balances(addr)
                line += f"balances: {bal}\n"
                print(f"  balances: {bal}", flush=True)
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

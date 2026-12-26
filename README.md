# Satoshi 2009 Lab

A browser lab for Bitcoin 0.1.0, the January 2009 release. It rebuilds the Genesis block from the values written in the source, hashes it with double SHA-256, and runs the 2009 script interpreter one opcode at a time. You can switch the interpreter to the rules from Bitcoin 0.3.10 (August 2010), when fifteen opcodes were switched off.

The lab also shows every byte of the Genesis block and of block 170, checks the real signature on the payment in block 170, and rebuilds the block reward and difficulty rules from `main.cpp`.

Everything runs in the browser. There is no server, no wallet and no network request.

![Desktop view](docs/desktop.png)

![Phone view](docs/phone.png)

## What it does

**Genesis block verifier and a 2009-style miner**

- Builds the Genesis coinbase transaction the way `main.cpp` does, hashes it to get the Merkle root, writes the 80-byte header and hashes the header twice with SHA-256.
- The result is `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`, the Genesis hash recorded in the source.
- Change the nonce (the Nonce +1 button adds one) or edit the coinbase headline, and the hash changes and misses the 2009 target. Restore Genesis puts the original values back.
- Mine a 2009-style block looks for a nonce whose hash starts with `0000`, an easy demo target, and shows the winning nonce, hashes tried, time and hash rate.

**Genesis byte X-ray**

- Shows the exact 285 bytes of the Genesis block as stored on the network, coloured by field.
- Click or tap a byte, or pick a field from the list, to see its meaning: version, previous hash, Merkle root, timestamp `1231006505` (3 Jan 2009, 18:15:05 UTC), bits `0x1d00ffff`, nonce `2083236893`, the transaction count, the coinbase with the Times headline, the 50 BTC output (5,000,000,000 satoshis) and the 65-byte public key.
- The lab hashes the bytes on the page and checks the block hash and Merkle root against the values printed in `main.cpp`.
- A note explains why the Genesis 50 BTC cannot be spent: in `AddToBlockIndex`, the Genesis block skips `ConnectBlock`, so its coinbase never enters the transaction index.

**Block 170**

- Shows the 490 bytes of block 170 (12 January 2009, 03:30:25 UTC), which holds the coinbase and the payment `f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16`.
- That payment spends 50 BTC from the coinbase of block 9 and pays 10 BTC to a new public key and 40 BTC back to the key that was spent. It is the payment known as the 10 BTC Satoshi Nakamoto sent to Hal Finney.
- The lab checks the block hash, the Merkle root and the payment txid from the bytes.
- Run in 2009 Script VM loads the real `scriptSig`, the `OP_CODESEPARATOR` that Bitcoin 0.1.0 puts between the two scripts, and the `scriptPubKey` of the block 9 output.

**Script VM**

- A step-by-step model of `EvalScript` from Bitcoin 0.1.0, with the stack shown after every opcode.
- Rule set switch: Jan 2009 (v0.1.0) or Aug 2010 (v0.3.10 lock-down). In the 2010 rules, `OP_CAT`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_INVERT`, `OP_AND`, `OP_OR`, `OP_XOR`, `OP_2MUL`, `OP_2DIV`, `OP_MUL`, `OP_DIV`, `OP_MOD`, `OP_LSHIFT` and `OP_RSHIFT` make the script fail as soon as they are read.
- Eight presets: the block 170 payment, OP_CAT doubling, OP_MUL and OP_DIV, OP_SUBSTR and OP_LEFT, an OP_XOR and OP_AND lock, OP_LSHIFT and OP_MUL, OP_RETURN, and a SHA-256 hash lock.
- For the block 170 payment, `OP_CHECKSIG` rebuilds the signed data (legacy SIGHASH_ALL) and checks the real secp256k1 ECDSA signature. Changing the transaction or the signature makes the check fail. Without a transaction, signature opcodes stop with a note.
- In Bitcoin 0.1.0, `OP_RETURN` only jumps to the end of the script, so `1 OP_RETURN` passes. From v0.3.6 on, `OP_RETURN` makes the script fail, so the same script fails under the Aug 2010 rules.
- You can write your own script, or add opcodes to the end with the Add menu. Text in quotes is pushed as bytes, plain numbers are pushed as numbers, and `0x...` pushes raw hex bytes.
- Bitcoin 0.1.0 had no limit on the size of a stack item. To keep the browser safe, the lab stops if one item would grow past 4,096 bytes.

**Consensus and money**

- Block reward by height, using the integer right shift `nSubsidy >>= (height / 210000)`, with a table of every era until the reward reaches zero.
- The total that will ever be issued comes out as 20,999,999.9769 BTC.
- The 2009 code reads `nBestHeight` in `GetBlockValue`. The lab notes this and uses the block's own height, as v0.3.10 does, which matches the chain: block 209,999 paid 50 BTC and block 210,000 paid 25 BTC.
- Difficulty retarget simulator for `GetNextWorkRequired`, with the 4x clamp and the limit at the starting target `0x1d00ffff`.
- An explanation of the off-by-one in the retarget loop, which steps back 2,015 blocks, and a comparison with a 2,016-gap measurement.

**Inside Bitcoin 0.1.0**

Short notes on parts of the 2009 source: the marketplace in `market.cpp`, IRC peer discovery in `irc.cpp`, the opcodes switched off in 2010 in `script.cpp`, block rewards, coinbase maturity and the Genesis coinbase in `main.cpp`, payments to an IP address (`checkorder` and `submitorder`), and the poker window layouts in `uibase.cpp` and `uiproject.fbp`.

## Sources

- Bitcoin 0.1.0 source release, `bitcoin-0.1.0.rar`, as kept on the Internet Archive.
- Bitcoin 0.3.10 source tag from the bitcoin/bitcoin repository. The `OP_RETURN` change was checked in the v0.3.6 source.
- The Genesis block and block 170 as stored on the Bitcoin network, used to check the bytes, hashes and signature.

## Run it on your computer

No build step and nothing to install. Any static file server works:

```
python3 -m http.server 8000
```

Then open http://localhost:8000.

Tests: `npm test` (Node.js 18 or newer, no packages).

## Licence

MIT, see [LICENSE](LICENSE). The Inter and IBM Plex Mono fonts are under the SIL Open Font License; their licences are in `vendor/fonts/`.

The Bitcoin 0.1.0 source is Copyright (c) 2009 Satoshi Nakamoto, under the MIT/X11 licence. Short excerpts are quoted for study.

Made by [@beautyofhelin](https://x.com/beautyofhelin).

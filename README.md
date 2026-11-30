# Wallet ECDSA

**Sign a file. Share it. Verify it.**

A small Rust CLI that puts wallet cryptography to work on everyday files. Derive an Ethereum public key and address from a private key, sign a document or image, and verify the signature locally.

[Quick start](#quick-start) · [CLI reference](#cli-reference) · [How it works](#how-it-works) · [Explore the code](#explore-the-code)

## What you can do

- **Create key files** from an existing secp256k1 private key, with an Ethereum address to identify the pair.
- **Sign any local file** by hashing its bytes with SHA-256 and signing the digest with ECDSA.
- **Verify a signature** using the file and public key, without sharing the private key.

The workflow runs offline once built. The private key stays with the signer; the file, public key, and signature are what the verifier needs.

## Quick start

### 1. Build from source

With Rust and Cargo installed:

```sh
git clone https://github.com/darth-cy/wallet_ecdsa.git
cd wallet_ecdsa
cargo build --release --locked
```

### 2. Create a demo key pair

Use a separate directory for the generated files:

```sh
mkdir demo
cd demo

../target/release/wallet_ecdsa generatekeypair \
  0000000000000000000000000000000000000000000000000000000000000001
```

This writes two files in the current directory:

| File | Contents |
| --- | --- |
| `ECDSA_PrivateKey_<address>` | Ethereum address and private key |
| `ECDSA_PublicKey_<address>` | Ethereum address and uncompressed public key |

> **Demo keys only.** The example private key above is public. Use disposable keys for this project. Private-key files are stored as plain text, and a key passed on the command line may appear in shell history or the process list.

The `generatekeypair` command derives a public key and address from the private key you supply. Supply exactly 64 hexadecimal characters, without a `0x` prefix.

### 3. Sign the included image

From the same `demo` directory:

```sh
../target/release/wallet_ecdsa sign \
  ../image.JPG ECDSA_PrivateKey_*
```

The signature is written to `ECDSA_Signature` in the current directory.

### 4. Verify it

```sh
../target/release/wallet_ecdsa verify \
  ../image.JPG ECDSA_PublicKey_* ECDSA_Signature
```

Expected output:

```text
Signature Verification Successful!
```

The wildcards in these examples select the single key pair in the fresh demo directory. For your own files, use the exact key-file paths.

Try changing a copy of the image and verifying it with the original signature: verification fails because the file's digest has changed.

## CLI reference

```text
wallet_ecdsa generatekeypair <private-key-hex>
wallet_ecdsa sign <file> <private-key-file>
wallet_ecdsa verify <file> <public-key-file> <signature-file>
```

| Command | Result |
| --- | --- |
| `generatekeypair` | Writes private and public key files named with the derived Ethereum address |
| `sign` | Writes the signature to `./ECDSA_Signature` |
| `verify` | Prints success when both the signature and key-file address check pass; panics on failure |

Arguments are positional. Quote paths that contain spaces. Key and signature output files are created in the working directory; an existing file with the same name is overwritten.

## How it works

```mermaid
flowchart TD
    F["File bytes"] --> H["SHA-256 digest"]
    H --> S["ECDSA signing"]
    K["Private key"] --> S
    S --> G["Signature"]
    H --> V["ECDSA verification"]
    G --> V
    P["Public key"] --> V
    V --> R["Valid or invalid"]
```

**Key derivation.** The secp256k1 library derives the public key from the supplied private key. The address helper hashes the public key's coordinates with Keccak-256, takes the last 20 bytes, and applies the project's mixed-case checksum logic.

**Signing.** The file is read in chunks and hashed with SHA-256. The secp256k1 library signs that 32-byte digest. The resulting ECDSA signature is saved as hexadecimal DER data.

**Verification.** The program hashes the supplied file again and checks the signature against the supplied public key. It also derives an Ethereum address from that key and compares it with the address recorded in the public-key file.

The public key must come from a source you trust to establish who signed the file. The address check confirms that the key file is internally consistent.

## Formats and scope

This is a compact project for learning about key derivation, file hashing, and digital signatures.

| Item | Format |
| --- | --- |
| Private key input | 32 bytes encoded as 64 hexadecimal characters |
| Public key | Uncompressed secp256k1 public key, encoded as hexadecimal |
| File digest | SHA-256 |
| Signature | ECDSA over secp256k1, encoded as hexadecimal DER |
| Address | Ethereum address derived from the public key, with the project's checksum casing |

The signing format is specific to this file-signing tool. Ethereum transactions, `personal_sign`, and EIP-712 use their own message formats and signing rules.

## Explore the code

| Source | Role |
| --- | --- |
| [`src/main.rs`](src/main.rs) | CLI workflow and output files |
| [`src/app.rs`](src/app.rs) | Command parsing |
| [`src/crypto.rs`](src/crypto.rs) | Key derivation, address helpers, ECDSA signing and verification |
| [`src/file_manipulation.rs`](src/file_manipulation.rs) | Streaming file hashing and key/signature file parsing |
| [`src/base16.rs`](src/base16.rs) and [`src/base58.rs`](src/base58.rs) | Encoding helpers |

The crypto module also includes Bitcoin key/address helpers carried alongside the Ethereum workflow. The CLI uses the Ethereum path.

To run the existing unit tests:

```sh
cargo test --locked
```

Those tests cover key encoding and address derivation. They do not cover the full file-signing workflow.

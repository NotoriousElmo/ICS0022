# Architecture and Data Flow

One C17 program (`secure_files/main.c`) using libsodium. Each run executes one command.

```mermaid
flowchart LR
    subgraph IN["Untrusted: input"]
        ARGS["arguments"]
        PW["password (no echo)"]
    end
    subgraph MEM["Trusted: process memory"]
        VAL["validator"]
        VER["hash check<br/>crypto_pwhash_str_verify"]
        KDF["Argon2id"]
        KEYS["key wrap<br/>XChaCha20-Poly1305"]
        STREAM["secretstream"]
    end
    subgraph DISK["Untrusted: disk (working folder)"]
        STORE[".secure_files/<br/>profile + key files"]
        DATA["FILE / FILE.enc"]
        LOGF["secure_files.log"]
    end
    ARGS --> VAL --> STREAM
    PW --> VER --> KDF -- "KEK" --> KEYS
    STORE -- "stored hash" --> VER
    KEYS <--> STORE
    KEYS -- "file key" --> STREAM
    STREAM <--> DATA
    VAL -.-> LOGF

```

## Keys

`password → verified against the stored Argon2id hash (USER.profile) → Argon2id → KEK → unwraps master key (USER.profile) → unwraps file key (USER.keys/ID.key) → decrypts FILE.enc`

* Every file has its own random key. Deleting its key file makes the `.enc` file impossible to decrypt.
* All keys are held in locked memory and wiped after use. Core dumps are disabled.

## Components

* Argument parser and validator: `is_valid_username`, `validate_path`.
* Authentication: `read_password` without echo, salted hash from `crypto_pwhash_str` checked with `crypto_pwhash_str_verify`, Argon2id `MODERATE`.
* Key wrapping: XChaCha20-Poly1305.
* Stream encryption: `crypto_secretstream`, 64 KiB chunks.
* File I/O: `O_NOFOLLOW | O_EXCL`, `fstat` on the file descriptor, owner check.
* Logger.

## On disk

The profile and key files live in `./.secure_files/` (folders `0700`). `FILE.enc` is written next to the original. All files are `0600`.

| File | Bytes | Contents |
| --- | --- | --- |
| `USER.profile` | 216 | password hash string 128 + salt 16 + nonce 24 + wrapped master key 32 + tag 16 (the AD is the hash and the salt) |
| `USER.keys/ID.key` | 72 | nonce 24 + wrapped file key 32 + tag 16 (the AD is `SF01` + file ID, the first 20 bytes of the `.enc` header) |
| `FILE.enc` | 44 + data | `SF01` (4) + file ID (16) + secretstream header (24) = 44 B. Encrypted 64 KiB chunks follow. Each chunk includes a 17-byte tag |

## Trust boundaries

User input. Local disk. Other local users. Process memory.

## Flows

* **init**: password ×2 → store its Argon2id hash → Argon2id with a new salt → KEK → wrap a random MEK → profile.
* **encrypt**: validate → open the input → password → verify the hash → unwrap MEK → new file key → wrap it into the `.key` file → stream to `.enc` → overwrite and remove the original.
* **decrypt**: the reverse of the encrypt process.
* **shred**: password → verify the hash → overwrite and remove the `.key` file → overwrite and remove the `.enc` file.

# Task 2 implementation- Simple Secure File Backup System

**Student:** Sohaib  
**Module:** 6G7V0033 Cryptography and Applications  

## Overview

This is my Task 2 implementation — a secure file backup system that encrypts files between two users using a mixed cryptographic approach.

## Features

- **Paillier Cryptosystem** — implemented from scratch for secure key exchange (connects to my Task 1 analysis)
- **AES-256-GCM** — symmetric encryption for files with built-in integrity checking
- **ECDSA Digital Signatures** — proves authenticity and detects tampering
- **Multi-user support** — each user has separate keys

## How It Works

1. Sender generates a random AES key
2. File is encrypted with AES-GCM (fast)
3. AES key is encrypted with receiver's Paillier public key (secure key exchange)
4. Sender signs the ciphertext with ECDSA (authenticity)
5. Receiver verifies signature, decrypts AES key with Paillier, then decrypts file

## Requirements

```
pip install pycryptodome
```

## Files

| File | Description |
|------|-------------|
| `paillier.py` | My Paillier implementation from scratch |
| `crypto_utils.py` | AES-GCM and ECDSA helper functions |
| `main.py` | Interactive demo with menu |

## Architecture

```
Sender                              Receiver
  │                                    │
  ├─► AES-GCM encrypts file            │
  ├─► Paillier encrypts AES key ───────┤
  ├─► ECDSA signs ciphertext           │
  └─► Sends bundle ────────────────────┼─► Verify signature
                                       ├─► Paillier decrypt AES key
                                       └─► AES-GCM decrypt file
```


## Usage

```bash
python main.py
```

Menu options:
1. Create new user
2. Encrypt file
3. Decrypt file
4. List users
5. Exit

## Why This Approach?

- **Paillier** ties into Task 1 where I explained the algorithm
- **AES-GCM** is fast for large files and provides integrity
- **ECDSA** proves who sent the file

Paillier alone is too slow for file encryption, so I use it just for encrypting the AES key — this is called a hybrid cryptosystem.
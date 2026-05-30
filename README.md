# 🔐 Hash Identifier

A powerful Python script to identify over 30 hash formats directly from the command line.

## 🚀 Features

- Identifies **30+ hash formats** (MD5, SHA-1, SHA-256, bcrypt, Argon2id, MySQL5, and more)
- **Confidence ranking**: High / Medium / Low with a reason for each guess
- **Command line support**: argument, pipe, or interactive input
- **Exit codes** for scripting (`0` = high confidence match, `1` = none)
- **Optional colored output** (requires `colorama`)
- No network, no filesystem access – instant and safe

## 📦 Installation

```bash
git clone https://github.com/DianaMikayelyan/hash-identifier.git
cd hash-identifier

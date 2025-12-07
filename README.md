# SecureVault Password Manager

A simple, CLI-based password manager built with Python. It uses strong cryptography and secure practices to store and manage passwords locally.

## Features

- Master password protection with secure hashing (Argon2id when available, SHA-256 fallback)
- Encrypted password storage using Fernet (AES-based authenticated encryption)
- Password generator with strength checking
- Breach check using Have I Been Pwned (k-anonymity API)
- Session timeout and clipboard auto-clear
- Add, retrieve, list, delete, and audit stored passwords

## Installation

```bash
git clone https://github.com/abdul-bari-mulla/SecureVault-PasswordManager.git
cd SecureVault-PasswordManager
```

```bash
pip install -r requirements.txt
```

## Usage
```bash
python password_manager.py
```

## Disclaimer

This project is for learning and personal use. Do not rely on it as your only password manager for critical production environments.
# Secure Password Manager

A command-line password manager built with Python that securely stores credentials using SQLite and encrypted local storage.

## Features

- Master password-based vault access
- Fernet encryption for stored passwords and notes
- PBKDF2 key derivation using SHA-256
- SQLite database for local credential storage
- Add, view, search, and delete password entries
- Masked password input in the Windows terminal
- Random salt generation for key derivation

## Technologies

- Python
- SQLite
- Cryptography
- Fernet
- PBKDF2
- SHA-256

## How It Works

The application derives an encryption key from the user's master password using PBKDF2 with SHA-256 and a randomly generated salt.

Passwords and optional notes are encrypted with Fernet before being stored in the SQLite database. Credentials are decrypted only when the user requests an entry.

## Installation

1. Clone the repository.

2. Install the required dependency:

```bash
pip install -r requirements.txt
```

3. Run the application:

```bash
python password_manager.py
```

On Windows, you can also use:

```bash
py password_manager.py
```

## Available Operations

The command-line interface allows users to:

1. Add a password
2. List saved entries
3. View an entry
4. Search by service
5. Delete an entry
6. Exit the application

## Security

- Passwords are not stored as plaintext in the database.
- Fernet provides authenticated symmetric encryption.
- The encryption key is derived from the master password using PBKDF2-HMAC-SHA256.
- A random salt is generated locally for key derivation.
- `vault.db` and `vault.salt` are excluded from Git using `.gitignore`.

> **Important:** This project was built for educational and portfolio purposes. It has not undergone a professional security audit and should not be relied upon for storing critical real-world credentials.

## Project Structure

```text
secure-password-manager/
├── password_manager.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Author

**Angel Abrigo**

Information Science Student — University of Maryland  
A.S. in Computer Science — Montgomery College

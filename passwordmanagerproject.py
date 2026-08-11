import os
import base64
import sqlite3
from pathlib import Path
import msvcrt  # for masked password input on Windows

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# Use the folder where this .py file is located as the base directory
BASE_DIR = Path(__file__).resolve().parent

DB_FILE = BASE_DIR / "vault.db"
SALT_FILE = BASE_DIR / "vault.salt"


def input_password(prompt: str = "Password: ") -> str:
    """Read a password from the console and show * for each character (Windows only)."""
    print(prompt, end="", flush=True)
    chars: list[str] = []

    while True:
        ch = msvcrt.getch()

        # Enter (carriage return or newline)
        if ch in (b"\r", b"\n"):
            print()  # move to next line
            break

        # Backspace
        if ch == b"\x08":
            if chars:
                chars.pop()
                # Move cursor back, overwrite with space, move back again
                print("\b \b", end="", flush=True)
            continue

        # Ctrl+C
        if ch == b"\x03":
            raise KeyboardInterrupt

        # Ignore special keys (arrows, etc.) that come as sequences
        if ch in (b"\x00", b"\xe0"):
            msvcrt.getch()  # skip the next byte of the sequence
            continue

        try:
            decoded = ch.decode("utf-8")
        except UnicodeDecodeError:
            continue

        chars.append(decoded)
        print("*", end="", flush=True)

    return "".join(chars)


def get_or_create_salt() -> bytes:
    """Return the salt; if it does not exist, create a new one."""
    if SALT_FILE.exists():
        return SALT_FILE.read_bytes()
    salt = os.urandom(16)
    SALT_FILE.write_bytes(salt)
    return salt


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive an encryption key from the master password using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    # Fernet uses a URL-safe base64-encoded key
    return base64.urlsafe_b64encode(key)


class PasswordManager:
    def __init__(self, db_path: Path = DB_FILE):
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path)
        self._create_tables()
        self.fernet: Fernet | None = None

    def _create_tables(self):
        """Create the passwords table if it does not exist."""
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                password_encrypted BLOB NOT NULL,
                notes_encrypted BLOB
            );
            """
        )
        self.conn.commit()

    def unlock(self):
        """Ask for the master password and initialize Fernet."""
        salt = get_or_create_salt()
        master_password = input_password("Master password: ")
        key = derive_key(master_password, salt)
        self.fernet = Fernet(key)

    def add_entry(self, service: str, username: str, password: str, notes: str = ""):
        """Add a new password entry to the database."""
        assert self.fernet is not None, "Vault is locked"
        enc_password = self.fernet.encrypt(password.encode("utf-8"))
        enc_notes = (
            self.fernet.encrypt(notes.encode("utf-8")) if notes else None
        )
        self.conn.execute(
            """
            INSERT INTO passwords (service, username, password_encrypted, notes_encrypted)
            VALUES (?, ?, ?, ?)
            """,
            (service, username, enc_password, enc_notes),
        )
        self.conn.commit()

    def list_entries(self):
        """Return a list of (id, service, username) for all entries."""
        cur = self.conn.execute(
            "SELECT id, service, username FROM passwords ORDER BY service"
        )
        return cur.fetchall()

    def get_entry(self, entry_id: int):
        """Return a full decrypted entry by its ID, or None if it does not exist."""
        assert self.fernet is not None, "Vault is locked"
        cur = self.conn.execute(
            """
            SELECT id, service, username, password_encrypted, notes_encrypted
            FROM passwords
            WHERE id = ?
            """,
            (entry_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        id_, service, username, pw_enc, notes_enc = row
        try:
            password = self.fernet.decrypt(pw_enc).decode("utf-8")
            notes = (
                self.fernet.decrypt(notes_enc).decode("utf-8")
                if notes_enc is not None
                else ""
            )
        except InvalidToken:
            raise SystemExit("Error decrypting data. Wrong key or corrupted DB.")
        return {
            "id": id_,
            "service": service,
            "username": username,
            "password": password,
            "notes": notes,
        }

    def search_by_service(self, term: str):
        """Search for entries where the service name contains the given term."""
        cur = self.conn.execute(
            """
            SELECT id, service, username
            FROM passwords
            WHERE lower(service) LIKE ?
            ORDER BY service
            """,
            (f"%{term.lower()}%",),
        )
        return cur.fetchall()

    def delete_entry(self, entry_id: int):
        """Delete an entry by its ID."""
        self.conn.execute("DELETE FROM passwords WHERE id = ?", (entry_id,))
        self.conn.commit()


def main():
    print("Password Manager with SQLite + cryptography")
    print("DB file:", DB_FILE.resolve())

    manager = PasswordManager()
    manager.unlock()

    while True:
        print("\nMenu:")
        print("1) Add password")
        print("2) List passwords")
        print("3) View entry details")
        print("4) Search by service")
        print("5) Delete entry")
        print("0) Exit")
        option = input("Option: ").strip()

        if option == "1":
            service = input("Service: ").strip()
            username = input("Username: ").strip()
            password = input_password("Password: ")
            notes = input("Notes (optional): ").strip()
            manager.add_entry(service, username, password, notes)
            print("Saved.")
        elif option == "2":
            entries = manager.list_entries()
            if not entries:
                print("No entries.")
            else:
                for _id, service, username in entries:
                    print(f"{_id} | {service} | {username}")
        elif option == "3":
            try:
                entry_id = int(input("ID to view: "))
            except ValueError:
                print("Invalid ID.")
                continue
            entry = manager.get_entry(entry_id)
            if entry is None:
                print("Not found.")
            else:
                print(f"Service : {entry['service']}")
                print(f"Username: {entry['username']}")
                print(f"Password: {entry['password']}")
                print(f"Notes   : {entry['notes']}")
        elif option == "4":
            term = input("Service contains: ").strip()
            results = manager.search_by_service(term)
            if not results:
                print("No results.")
            else:
                for _id, service, username in results:
                    print(f"{_id} | {service} | {username}")
        elif option == "5":
            try:
                entry_id = int(input("ID to delete: "))
            except ValueError:
                print("Invalid ID.")
                continue
            manager.delete_entry(entry_id)
            print("Deleted.")
        elif option == "0":
            print("Bye.")
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()

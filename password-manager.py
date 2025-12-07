import os
import json
import time
import secrets
import string
import hashlib
import getpass
import requests
import pyperclip
from pathlib import Path
from datetime import datetime, timedelta
import base64

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Argon2id setup
try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError
    ARGON2_AVAILABLE = True
except ImportError:
    ARGON2_AVAILABLE = False
    print("[WARNING] argon2-cffi not installed. Master password will use SHA-256 fallback.")


class PasswordGenerator:
    @staticmethod
    def generate(length=16, use_upper=True, use_lower=True,
                 use_digits=True, use_symbols=True):
        charset = ""
        if use_upper:
            charset += string.ascii_uppercase
        if use_lower:
            charset += string.ascii_lowercase
        if use_digits:
            charset += string.digits
        if use_symbols:
            charset += "!@#$%^&*()-_=+[]{}|;:,.<>?"

        if not charset or length < 8:
            raise ValueError("Choose enough character types and length ≥ 8")

        password = []
        if use_upper:
            password.append(secrets.choice(string.ascii_uppercase))
        if use_lower:
            password.append(secrets.choice(string.ascii_lowercase))
        if use_digits:
            password.append(secrets.choice(string.digits))
        if use_symbols:
            password.append(secrets.choice("!@#$%^&*()-_=+[]{}|;:,.<>?"))

        for _ in range(length - len(password)):
            password.append(secrets.choice(charset))

        secrets.SystemRandom().shuffle(password)
        return "".join(password)

    @staticmethod
    def check_strength(password):
        score = 0
        feedback = []

        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
        else:
            feedback.append("Use at least 8 characters (12+ recommended).")

        if any(c.islower() for c in password):
            score += 1
        else:
            feedback.append("Add lowercase letters.")
        if any(c.isupper() for c in password):
            score += 1
        else:
            feedback.append("Add uppercase letters.")
        if any(c.isdigit() for c in password):
            score += 1
        else:
            feedback.append("Add digits.")
        if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password):
            score += 1
        else:
            feedback.append("Add special characters.")

        common_patterns = ["123", "abc", "qwerty", "password", "admin"]
        if any(p in password.lower() for p in common_patterns):
            score -= 2
            feedback.append("Avoid common patterns or obvious sequences.")

        if score >= 6:
            strength = "STRONG"
        elif score >= 4:
            strength = "MODERATE"
        else:
            strength = "WEAK"

        return {
            "score": max(0, score),
            "strength": strength,
            "feedback": feedback if feedback else ["Password looks good!"],
        }


class BreachChecker:
    API_URL = "https://api.pwnedpasswords.com/range/"

    @staticmethod
    def check_password(password):
        sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1_hash[:5], sha1_hash[5:]
        try:
            r = requests.get(f"{BreachChecker.API_URL}{prefix}", timeout=5)
            r.raise_for_status()
            hashes = (line.split(":") for line in r.text.splitlines())
            for hash_suffix, count in hashes:
                if hash_suffix == suffix:
                    return {"breached": True, "count": int(count)}
            return {"breached": False, "count": 0}
        except Exception as e:
            print(f"[WARNING] Breach check failed: {e}")
            return {"breached": None, "count": 0}


class PasswordManager:
    SESSION_TIMEOUT_MINUTES = 15
    CLIPBOARD_CLEAR_SECONDS = 30

    def __init__(self, vault_file="vault.json"):
        self.vault_file = vault_file
        self.vault_data = {"master_hash": None, "salt": None, "passwords": {}}
        self.cipher = None
        self.is_authenticated = False
        self.last_active = datetime.now()

        if Path(vault_file).exists():
            self._load_vault()

    # ---------- internal helpers ----------

    def _pbkdf2_key(self, master_password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
        return Fernet(key)

    def _hash_password(self, password):
        if ARGON2_AVAILABLE:
            ph = PasswordHasher()
            return ph.hash(password)
        return hashlib.sha256(password.encode()).hexdigest()

    def _verify_password(self, password, hash_value):
        if ARGON2_AVAILABLE:
            ph = PasswordHasher()
            try:
                ph.verify(hash_value, password)
                return True
            except VerifyMismatchError:
                return False
        return self._hash_password(password) == hash_value

    def _load_vault(self):
        try:
            with open(self.vault_file, "r", encoding="utf-8") as f:
                self.vault_data = json.load(f)
        except Exception as e:
            print(f"[ERROR] Failed to load vault: {e}")

    def _save_vault(self):
        try:
            with open(self.vault_file, "w", encoding="utf-8") as f:
                json.dump(self.vault_data, f, indent=4)
        except Exception as e:
            print(f"[ERROR] Failed to save vault: {e}")

    # ---------- session & auth ----------

    def _update_last_active(self):
        self.last_active = datetime.now()

    def check_session(self):
        if datetime.now() - self.last_active > timedelta(
            minutes=self.SESSION_TIMEOUT_MINUTES
        ):
            print("\n[SECURITY] Session expired. Please re-authenticate.")
            self.is_authenticated = False
            self.authenticate()
        else:
            self._update_last_active()

    def setup_master(self):
        """Interactive loop to set a strong master password."""
        if self.vault_data["master_hash"]:
            print("[ERROR] Master password already set.")
            return False

        while True:
            print("\n=== Master Password Setup ===")
            master = getpass.getpass("Create master password (or leave blank to quit): ")
            if master == "":
                print("[INFO] Master password setup cancelled.")
                return False

            confirm = getpass.getpass("Confirm master password: ")
            if master != confirm:
                print("[ERROR] Passwords do not match. Please try again.\n")
                continue

            strength = PasswordGenerator.check_strength(master)
            print(f"Strength: {strength['strength']} (Score: {strength['score']}/6)")
            for fb in strength["feedback"]:
                print(f"  • {fb}")

            if strength["strength"] == "WEAK":
                retry = input(
                        "[ERROR] Master password is WEAK. Try again? (Y/n): "
                    ).strip().lower()
                if retry == "n":
                    print("[INFO] Master password setup cancelled.")
                    return False
                print()
                continue

            # If we reach here, password is acceptable
            salt = os.urandom(16)
            self.vault_data["salt"] = base64.b64encode(salt).decode()
            self.vault_data["master_hash"] = self._hash_password(master)

            self.cipher = self._pbkdf2_key(master, salt)
            self.is_authenticated = True
            self._save_vault()

            print("[SUCCESS] Master password created.")
            self._update_last_active()
            return True


    def authenticate(self):
        if not self.vault_data["master_hash"]:
            print("[ERROR] No master password set. Run setup first.")
            return False

        print("\n=== Authentication ===")
        master = getpass.getpass("Enter master password: ")

        if not self._verify_password(master, self.vault_data["master_hash"]):
            print("[ERROR] Incorrect master password.")
            return False

        salt = base64.b64decode(self.vault_data["salt"])
        self.cipher = self._pbkdf2_key(master, salt)
        self.is_authenticated = True
        self._update_last_active()

        print("[SUCCESS] Authentication successful.")
        return True

    # ---------- password CRUD ----------

    def add_password(self, service, username, password):
        self.check_session()
        if not self.is_authenticated:
            print("[ERROR] Not authenticated.")
            return False

        encrypted_password = self.cipher.encrypt(password.encode()).decode()
        self.vault_data["passwords"][service] = {
            "username": username,
            "password": encrypted_password,
        }
        self._save_vault()
        print(f"[SUCCESS] Password for '{service}' added.")
        self._update_last_active()
        return True

    def get_password(self, service, copy_clipboard=False):
        self.check_session()
        if not self.is_authenticated:
            print("[ERROR] Not authenticated.")
            return None

        if service not in self.vault_data["passwords"]:
            print(f"[ERROR] No password found for '{service}'.")
            return None

        entry = self.vault_data["passwords"][service]
        decrypted = self.cipher.decrypt(entry["password"].encode()).decode()

        if copy_clipboard:
            try:
                pyperclip.copy(decrypted)
                print(
                    f"[INFO] Password for '{service}' copied to clipboard "
                    f"(auto-clear in {self.CLIPBOARD_CLEAR_SECONDS} seconds)."
                )
                time.sleep(self.CLIPBOARD_CLEAR_SECONDS)
                pyperclip.copy("")
                print("[SECURITY] Clipboard cleared.")
            except pyperclip.PyperclipException as e:
                print(f"[WARNING] Clipboard error: {e}")

        self._update_last_active()
        return {"username": entry["username"], "password": decrypted}

    def list_services(self):
        self.check_session()
        if not self.is_authenticated:
            print("[ERROR] Not authenticated.")
            return

        services = list(self.vault_data["passwords"].keys())
        if not services:
            print("[INFO] No passwords stored yet.")
            return

        print("\n=== Stored Services ===")
        for idx, svc in enumerate(services, 1):
            username = self.vault_data["passwords"][svc]["username"]
            print(f"{idx}. {svc} ({username})")

        self._update_last_active()

    def delete_password(self, service):
        self.check_session()
        if not self.is_authenticated:
            print("[ERROR] Not authenticated.")
            return False

        if service in self.vault_data["passwords"]:
            del self.vault_data["passwords"][service]
            self._save_vault()
            print(f"[SUCCESS] Password for '{service}' deleted.")
            self._update_last_active()
            return True

        print(f"[ERROR] No password found for '{service}'.")
        return False

    # ---------- audit ----------

    def audit_passwords(self):
        self.check_session()
        if not self.is_authenticated:
            print("[ERROR] Not authenticated.")
            return

        bc = BreachChecker()
        pg = PasswordGenerator()

        print("\n=== Password Audit ===")
        issues = 0

        for service, data in self.vault_data["passwords"].items():
            print(f"\nChecking '{service}'...")
            password = self.cipher.decrypt(data["password"].encode()).decode()

            strength = pg.check_strength(password)
            if strength["strength"] == "WEAK":
                print(f"  ⚠️  WEAK password (score: {strength['score']}/6)")
                issues += 1

            breach_result = bc.check_password(password)
            if breach_result["breached"]:
                print(
                    f"  🚨 BREACHED! Found in {breach_result['count']} breaches."
                )
                issues += 1
            elif breach_result["breached"] is False:
                print("  ✓ Not found in breaches.")

        print("\n" + "=" * 40)
        if issues == 0:
            print("✓ All passwords look secure.")
        else:
            print(
                f"⚠️  Found {issues} issue(s). "
                "Consider updating weak or breached passwords."
            )

        self._update_last_active()


# ---------- CLI ----------

def add_password_flow(pm: PasswordManager, pg: PasswordGenerator):
    service = input("Service name: ").strip()
    username = input("Username: ").strip()

    print("\nChoose password option:")
    print("  1) Enter your own password")
    print("  2) Generate a secure password (16 chars, mixed types)")
    choice = input("Choice (1/2): ").strip()

    if choice == "2":
        # Simple, opinionated secure default
        print("\n=== Password Generator ===")
        try:
            password = pg.generate()  # uses default: length=16, all types
            print(f"\nGenerated Password: {password}")
        except Exception as e:
            print(f"[ERROR] {e}")
            return
    else:
        password = getpass.getpass("Password: ")

    # Strength check (for both manual and generated)
    st = pg.check_strength(password)
    print(f"\nStrength: {st['strength']} (Score: {st['score']}/6)")
    for fb in st["feedback"]:
        print(f"  • {fb}")

    if st["strength"] == "WEAK":
        confirm = input(
            "Password is WEAK. Save anyway? (y/N): "
        ).strip().lower() == "y"
        if not confirm:
            print("[INFO] Password not saved.")
            return

    pm.add_password(service, username, password)



def main():
    pm = PasswordManager()
    pg = PasswordGenerator()

    first_time = (
        not Path("vault.json").exists() or not pm.vault_data["master_hash"]
    )
    if first_time:
        print("Welcome to SecureVault Password Manager!")
        created = pm.setup_master()
        if not created:
            # User cancelled or failed repeatedly
            print("[INFO] Exiting without creating a vault.")
            return
    else:
        if not pm.authenticate():
            print("[INFO] Exiting due to failed authentication.")
            return

    if not pm.is_authenticated:
        return

    menu = """
========================================
SecureVault Password Manager
========================================
1. Add Password
2. Get Password
3. List Services
4. Delete Password
5. Audit All Passwords
6. Exit
========================================
"""

    while True:
        pm.check_session()
        print(menu)
        choice = input("Select option: ").strip()

        if choice == "1":
            add_password_flow(pm, pg)

        elif choice == "2":
            service = input("Service name: ").strip()
            cp = input("Copy to clipboard? (y/N): ").lower() == "y"
            result = pm.get_password(service, copy_clipboard=cp)
            if result:
                print(
                    f"\nUsername: {result['username']}\n"
                    f"Password: {result['password']}"
                )

        elif choice == "3":
            pm.list_services()

        elif choice == "4":
            service = input("Service name: ").strip()
            pm.delete_password(service)

        elif choice == "5":
            pm.audit_passwords()

        elif choice == "6":
            print("Goodbye!")
            break

        else:
            print("[ERROR] Invalid option.")


if __name__ == "__main__":
    main()

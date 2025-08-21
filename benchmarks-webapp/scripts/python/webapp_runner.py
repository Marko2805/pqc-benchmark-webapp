#!/usr/bin/env python3
"""
Enhanced Cryptographic Benchmarking Suite v2.0
Supports both Classical and Post-Quantum algorithms
Compatible with webapp backend - Windows Optimized Version
CORRECTED: RSA-KEM implementation and BenchmarkResult structure with PrecisionTimer
"""

import os
import sys
import json
import csv
import time
import hashlib
import argparse
import statistics
import timeit
from datetime import datetime
from pathlib import Path
from contextlib import contextmanager
from typing import List, Tuple, Optional

# Force UTF-8 encoding for Windows
if sys.platform.startswith("win"):
    # Configure console for UTF-8 on Windows
    import locale
    import codecs

    # Set environment variables for UTF-8
    os.environ["PYTHONIOENCODING"] = "utf-8"

    # Reconfigure stdout for UTF-8
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        except:
            pass
    else:
        # For older Python versions
        sys.stdout = codecs.getwriter("utf-8")(sys.stdout.buffer)
        sys.stderr = codecs.getwriter("utf-8")(sys.stderr.buffer)

# Import cryptographic libraries with error handling
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, padding
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.backends import default_backend

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

try:
    import oqs

    HAS_OQS = True
except ImportError:
    HAS_OQS = False

try:
    import quantcrypt

    HAS_QUANTCRYPT = True
except ImportError:
    HAS_QUANTCRYPT = False

# Global variables
results = []
test_data_info = {}


def log_progress(message, progress=None, total=None):
    """Windows-optimized progress logging with UTF-8 encoding"""
    try:
        # Use safe characters for Windows console
        safe_message = (
            message.replace("✓", "[OK]").replace("✗", "[FAIL]").replace("±", "+/-")
        )

        # Print with explicit flush for real-time output
        print(safe_message, flush=True)

        # Also write to Windows event if needed
        if sys.platform.startswith("win"):
            # Force buffer flush for Windows
            sys.stdout.flush()

    except Exception as e:
        # Ultra-safe fallback
        try:
            fallback_msg = str(message).encode("ascii", "replace").decode("ascii")
            print(fallback_msg, flush=True)
        except:
            print("Log message encoding error", flush=True)


class PrecisionTimer:
    """Timer haute précision pour les opérations cryptographiques rapides"""

    def __init__(self, name: str = "Timer"):
        self.name = name
        self.measurements: List[float] = []
        self._min_duration = 1e-9  # 1 nanoseconde minimum

    @contextmanager
    def measure(self):
        """Context manager pour mesurer le temps avec haute précision"""
        start = timeit.default_timer()
        try:
            yield
        finally:
            end = timeit.default_timer()
            duration = max(end - start, self._min_duration)
            self.measurements.append(duration)

    def add_measurement(self, duration: float):
        """Ajouter une mesure manuelle"""
        self.measurements.append(max(duration, self._min_duration))

    def get_stats(self) -> Tuple[float, float]:
        """Retourne (moyenne, écart-type)"""
        if not self.measurements:
            return 0.0, 0.0

        avg = statistics.mean(self.measurements)

        if len(self.measurements) > 1:
            std = statistics.stdev(self.measurements)
        else:
            std = 0.0

        return avg, std

    def reset(self):
        """Réinitialiser les mesures"""
        self.measurements.clear()

    def __len__(self):
        return len(self.measurements)


class BenchmarkResult:
    """Classe améliorée pour stocker les résultats de benchmark avec timers précis"""

    def __init__(self, algorithm: str, algorithm_type: str, subtype: str):
        self.algorithm = algorithm
        self.type = algorithm_type
        self.subtype = subtype
        self.language = "Python"

        # Timers haute précision pour chaque opération
        self.keygen_timer = PrecisionTimer("KeyGen")
        self.sign_timer = PrecisionTimer("Sign")
        self.verify_timer = PrecisionTimer("Verify")
        self.encrypt_timer = PrecisionTimer("Encrypt")
        self.decrypt_timer = PrecisionTimer("Decrypt")

        # Cache pour les statistiques (calculées à la demande)
        self._stats_cache = {}

        # Tailles et métadonnées
        self.public_key_size = 0
        self.private_key_size = 0
        self.signature_size = 0
        self.ciphertext_size = 0
        self.ciphertext_size_bytes = 0
        self.shared_secret_size_bytes = 0
        self.ciphertext_overhead_bytes = 0

        # Métadonnées d'entrée
        self.input_type = "generated"
        self.input_size_bytes = 0
        self.data_size = 0

    def add_timing(self, operation: str, duration: float):
        """Ajouter une mesure de temps pour une opération"""
        timer = getattr(self, f"{operation}_timer", None)
        if timer:
            timer.add_measurement(duration)
            # Invalider le cache
            self._stats_cache.clear()

    def _get_timer_stats(self, operation: str) -> Tuple[float, float]:
        """Obtenir les stats d'un timer avec cache"""
        cache_key = f"{operation}_stats"
        if cache_key not in self._stats_cache:
            timer = getattr(self, f"{operation}_timer", None)
            if timer:
                self._stats_cache[cache_key] = timer.get_stats()
            else:
                self._stats_cache[cache_key] = (0.0, 0.0)
        return self._stats_cache[cache_key]

    # Properties pour compatibilité avec l'ancien code
    @property
    def keygen_avg(self) -> float:
        return self._get_timer_stats("keygen")[0]

    @property
    def keygen_std(self) -> float:
        return self._get_timer_stats("keygen")[1]

    @property
    def sign_avg(self) -> float:
        return self._get_timer_stats("sign")[0]

    @property
    def sign_std(self) -> float:
        return self._get_timer_stats("sign")[1]

    @property
    def verify_avg(self) -> float:
        return self._get_timer_stats("verify")[0]

    @property
    def verify_std(self) -> float:
        return self._get_timer_stats("verify")[1]

    @property
    def encrypt_avg(self) -> float:
        return self._get_timer_stats("encrypt")[0]

    @property
    def encrypt_std(self) -> float:
        return self._get_timer_stats("encrypt")[1]

    @property
    def decrypt_avg(self) -> float:
        return self._get_timer_stats("decrypt")[0]

    @property
    def decrypt_std(self) -> float:
        return self._get_timer_stats("decrypt")[1]

    def to_dict(self) -> dict:
        """Convertir en dictionnaire pour export CSV/JSON"""
        return {
            "algorithm": self.algorithm,
            "type": self.type,
            "subtype": self.subtype,
            "language": self.language,
            "input_type": self.input_type,
            "input_size_bytes": self.input_size_bytes,
            "data_size": self.data_size,
            "keygen_avg": self.keygen_avg,
            "keygen_std": self.keygen_std,
            "sign_avg": self.sign_avg,
            "sign_std": self.sign_std,
            "verify_avg": self.verify_avg,
            "verify_std": self.verify_std,
            "encrypt_avg": self.encrypt_avg,
            "encrypt_std": self.encrypt_std,
            "decrypt_avg": self.decrypt_avg,
            "decrypt_std": self.decrypt_std,
            "public_key_size": self.public_key_size,
            "private_key_size": self.private_key_size,
            "signature_size": self.signature_size,
            "ciphertext_size": self.ciphertext_size,
            "ciphertext_size_bytes": self.ciphertext_size_bytes,
            "shared_secret_size_bytes": self.shared_secret_size_bytes,
            "ciphertext_overhead_bytes": self.ciphertext_overhead_bytes,
        }

    def display_results(self):
        """Display formatted results"""
        log_progress(f"Results for {self.algorithm}:")

        if self.subtype == "KEM":
            if self.data_size > 0:
                log_progress(f"    Data size:      {self.data_size} bytes")
            log_progress(
                f"    Key Generation: {self.keygen_avg:.6f}s +/- {self.keygen_std:.6f}s"
            )
            log_progress(
                f"    Encapsulation:  {self.encrypt_avg:.6f}s +/- {self.encrypt_std:.6f}s"
            )
            log_progress(
                f"    Decapsulation:  {self.decrypt_avg:.6f}s +/- {self.decrypt_std:.6f}s"
            )
            log_progress(f"    Public Key:     {self.public_key_size} bytes")
            log_progress(f"    Private Key:    {self.private_key_size} bytes")
            log_progress(f"    Ciphertext:     {self.ciphertext_size} bytes")
            if self.shared_secret_size_bytes > 0:
                log_progress(
                    f"    Shared Secret:  {self.shared_secret_size_bytes} bytes"
                )
                log_progress(
                    f"    Overhead:       {self.ciphertext_overhead_bytes} bytes"
                )
        else:  # Signature
            log_progress(f"    Data signed:    {self.input_size_bytes} bytes")
            log_progress(
                f"    Key Generation: {self.keygen_avg:.6f}s +/- {self.keygen_std:.6f}s"
            )
            log_progress(
                f"    Signing:        {self.sign_avg:.6f}s +/- {self.sign_std:.6f}s"
            )
            log_progress(
                f"    Verification:   {self.verify_avg:.6f}s +/- {self.verify_std:.6f}s"
            )
            log_progress(f"    Public Key:     {self.public_key_size} bytes")
            log_progress(f"    Private Key:    {self.private_key_size} bytes")
            log_progress(f"    Signature:      {self.signature_size} bytes")

        log_progress("")


class InputManager:
    """Manages input data for benchmarks - Windows optimized"""

    def __init__(self):
        self.data = None
        self.size_bytes = 0
        self.source_type = None
        self.source_info = {}

    def load_from_file(self, filepath):
        """Load test data from file"""
        try:
            # Convert to Path for better Windows compatibility
            file_path = Path(filepath)

            if not file_path.exists():
                raise FileNotFoundError(f"File not found: {filepath}")

            # Store metadata
            self.source_type = "file"
            self.source_info = {
                "file_name": file_path.name,
                "file_type": file_path.suffix.lower(),
                "full_path": str(file_path.absolute()),
            }

            # Read file content based on extension
            if file_path.suffix.lower() in [
                ".txt",
                ".md",
                ".py",
                ".js",
                ".html",
                ".xml",
            ]:
                # Text files
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    self.data = content.encode("utf-8")
            else:
                # Binary files
                with open(file_path, "rb") as f:
                    self.data = f.read()

            self.size_bytes = len(self.data)
            log_progress(f"Loaded file: {file_path.name} ({self.size_bytes} bytes)")

        except Exception as e:
            log_progress(f"Error loading file {filepath}: {e}")
            raise

    def load_from_text(self, text):
        """Load test data from text string"""
        self.data = text.encode("utf-8")
        self.size_bytes = len(self.data)
        self.source_type = "text"
        self.source_info = {"length": len(text)}
        log_progress(f"Loaded text data ({self.size_bytes} bytes)")

    def generate_test_data(self, size_bytes, data_type="text"):
        """Generate test data of specified size and type"""
        self.size_bytes = size_bytes
        self.source_type = "generated"
        self.source_info = {"data_type": data_type, "size": size_bytes}

        if data_type == "text":
            # Generate repeated pattern text
            pattern = "Alice and Bob walk into a cryptography conference. "
            repeat_count = (size_bytes // len(pattern.encode("utf-8"))) + 1
            text = (pattern * repeat_count)[:size_bytes]
            self.data = text.encode("utf-8")[:size_bytes]

        elif data_type == "random":
            # Generate random bytes
            self.data = os.urandom(size_bytes)

        elif data_type == "zero":
            # Generate zero bytes
            self.data = b"\x00" * size_bytes

        else:
            # Default to text
            pattern = "Test data pattern. "
            repeat_count = (size_bytes // len(pattern.encode("utf-8"))) + 1
            text = (pattern * repeat_count)[:size_bytes]
            self.data = text.encode("utf-8")[:size_bytes]

        log_progress(f"Generated {data_type} data ({self.size_bytes} bytes)")

    def get_hash(self):
        """Get SHA-256 hash of the data"""
        if self.data is None:
            return b""
        return hashlib.sha256(self.data).digest()


def setup_output_directory(output_dir):
    """Setup output directory with Windows path handling"""
    try:
        # Convert to Path for better Windows compatibility
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)
        return str(output_path.absolute())
    except Exception as e:
        log_progress(f"Error creating output directory: {e}")
        raise


def parse_algorithms(algorithms_str):
    """Parse algorithms string into dictionary"""
    algorithms = {}

    if not algorithms_str or algorithms_str.lower() == "all":
        algorithms["classical"] = ["all"]
        algorithms["postQuantum"] = ["all"]
        return algorithms

    parts = [part.strip().lower() for part in algorithms_str.split(",")]

    for part in parts:
        if part == "classical":
            algorithms["classical"] = ["all"]
        elif part == "postquantum":
            algorithms["postQuantum"] = ["all"]
        elif part == "kem":
            algorithms.setdefault("classical", []).append("kem")
            algorithms.setdefault("postQuantum", []).append("kem")
        elif part == "signature":
            algorithms.setdefault("classical", []).append("signature")
            algorithms.setdefault("postQuantum", []).append("signature")
        elif part == "all":
            algorithms["classical"] = ["all"]
            algorithms["postQuantum"] = ["all"]

    if not algorithms:
        algorithms["classical"] = ["all"]
        algorithms["postQuantum"] = ["all"]

    return algorithms


def benchmark_rsa_kem(key_size, num_runs, input_manager):
    """Benchmark RSA-KEM avec mesures précises (corrected implementation)"""

    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import serialization
    import os

    algorithm_name = f"RSA-KEM-{key_size}"
    result = BenchmarkResult(algorithm_name, "Classical", "KEM")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    # Fixed 32-byte shared secret for KEM
    shared_secret_size = 32
    result.shared_secret_size_bytes = shared_secret_size
    result.data_size = shared_secret_size

    log_progress(f"Benchmarking KEM: {algorithm_name}")
    log_progress(f"  Using shared secret size: {shared_secret_size} bytes")

    try:
        for run in range(num_runs):
            log_progress("")

            # Key Generation avec timer précis
            with result.keygen_timer.measure():
                private_key = rsa.generate_private_key(
                    public_exponent=65537, key_size=key_size
                )
                public_key = private_key.public_key()

            # Calculate key sizes on first run
            if run == 0:
                try:
                    private_pem = private_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                    public_pem = public_key.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    result.private_key_size = len(private_pem)
                    result.public_key_size = len(public_pem)
                except Exception as e:
                    log_progress(f"Warning: Could not calculate RSA-KEM key sizes: {e}")
                    result.private_key_size = key_size // 8 * 5
                    result.public_key_size = key_size // 8

            # Generate random shared secret
            shared_secret = os.urandom(shared_secret_size)

            # Encapsulation (encryption) avec timer précis
            with result.encrypt_timer.measure():
                ciphertext = public_key.encrypt(
                    shared_secret,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )

            if run == 0:
                result.ciphertext_size = len(ciphertext)
                result.ciphertext_size_bytes = len(ciphertext)
                result.ciphertext_overhead_bytes = len(ciphertext) - shared_secret_size

            # Decapsulation (decryption) avec timer précis
            with result.decrypt_timer.measure():
                decrypted_secret = private_key.decrypt(
                    ciphertext,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None,
                    ),
                )

            # Verify shared secret
            if shared_secret != decrypted_secret:
                raise ValueError(f"RSA-KEM-{key_size} shared secret mismatch!")

    except Exception as e:
        log_progress(f"Error benchmarking {algorithm_name}: {str(e)}")
        return None

    # Affichage des résultats
    result.display_results()
    return result


def benchmark_rsa_pss(key_size, num_runs, input_manager):
    """Benchmark RSA-PSS avec mesures précises"""

    algorithm_name = f"RSA-PSS-{key_size}"
    result = BenchmarkResult(algorithm_name, "Classical", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes
    result.data_size = input_manager.size_bytes

    log_progress(f"Benchmarking Signature: {algorithm_name}")

    try:
        for run in range(num_runs):
            log_progress("")

            # Key Generation avec timer précis
            with result.keygen_timer.measure():
                private_key = rsa.generate_private_key(
                    public_exponent=65537, key_size=key_size
                )
                public_key = private_key.public_key()

            # Calculate key sizes on first run
            if run == 0:
                try:
                    private_pem = private_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                    public_pem = public_key.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    result.private_key_size = len(private_pem)
                    result.public_key_size = len(public_pem)
                except Exception as e:
                    log_progress(f"Warning: Could not calculate RSA key sizes: {e}")
                    # Estimation approximative
                    result.private_key_size = key_size // 8 * 5  # Estimation
                    result.public_key_size = key_size // 8

            # Signing avec timer précis
            with result.sign_timer.measure():
                signature = private_key.sign(
                    input_manager.data,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ),
                    hashes.SHA256(),
                )

            if run == 0:
                result.signature_size = len(signature)

            # Verification avec timer précis
            with result.verify_timer.measure():
                try:
                    public_key.verify(
                        signature,
                        input_manager.data,
                        padding.PSS(
                            mgf=padding.MGF1(hashes.SHA256()),
                            salt_length=padding.PSS.MAX_LENGTH,
                        ),
                        hashes.SHA256(),
                    )
                    verification_success = True
                except Exception:
                    verification_success = False

            if not verification_success:
                raise ValueError(f"RSA-PSS-{key_size} signature verification failed!")

    except Exception as e:
        log_progress(f"Error benchmarking {algorithm_name}: {str(e)}")
        return None

    # Affichage des résultats
    result.display_results()
    return result


def benchmark_ed25519(num_runs, input_manager):
    """Benchmark Ed25519 avec mesures précises"""

    result = BenchmarkResult("Ed25519", "Classical", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes
    result.data_size = input_manager.size_bytes

    log_progress("Benchmarking Signature: Ed25519")

    try:
        for run in range(num_runs):
            # Key Generation avec timer précis
            with result.keygen_timer.measure():
                private_key = ed25519.Ed25519PrivateKey.generate()
                public_key = private_key.public_key()

            # Calculer les tailles (une seule fois)
            if run == 0:
                try:
                    private_raw = private_key.private_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PrivateFormat.Raw,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                    public_raw = public_key.public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw,
                    )
                    result.private_key_size = len(private_raw)
                    result.public_key_size = len(public_raw)
                except Exception as e:
                    log_progress(f"Warning: Could not get Ed25519 raw key sizes: {e}")
                    # Utiliser les tailles standard Ed25519
                    result.private_key_size = 32
                    result.public_key_size = 32

            # Signing avec timer précis
            with result.sign_timer.measure():
                signature = private_key.sign(input_manager.data)

            if run == 0:
                result.signature_size = len(signature)

            # Verification avec timer précis
            with result.verify_timer.measure():
                try:
                    public_key.verify(signature, input_manager.data)
                    verification_success = True
                except Exception:
                    verification_success = False

            if not verification_success:
                raise ValueError("Ed25519 signature verification failed!")

    except Exception as e:
        log_progress(f"Error benchmarking Ed25519: {str(e)}")
        return None

    # Affichage des résultats
    result.display_results()
    return result


def benchmark_ecdh(curve_name, num_runs, input_manager):
    """Benchmark ECDH Key Exchange (VERSION CORRIGÉE)"""

    algorithm_name = f"ECDH-{curve_name.upper()}"
    result = BenchmarkResult(algorithm_name, "Classical", "KeyExchange")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"Benchmarking Key Exchange: {algorithm_name}")

    # Curve mapping
    curve_map = {
        "secp256r1": ec.SECP256R1(),
        "secp384r1": ec.SECP384R1(),
        "secp521r1": ec.SECP521R1(),
    }

    if curve_name.lower() not in curve_map:
        log_progress(f"Unsupported curve: {curve_name}")
        return None

    curve = curve_map[curve_name.lower()]

    try:
        for run in range(num_runs):
            log_progress("")

            # Alice generates key pair avec timer précis
            with result.keygen_timer.measure():
                alice_private_key = ec.generate_private_key(curve)
                alice_public_key = alice_private_key.public_key()

            # Bob generates key pair
            bob_private_key = ec.generate_private_key(curve)
            bob_public_key = bob_private_key.public_key()

            # Key sizes (calculate once)
            if run == 0:
                # Get key sizes avec gestion d'erreurs
                try:
                    alice_public_pem = alice_public_key.public_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                    alice_private_pem = alice_private_key.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                    result.public_key_size = len(alice_public_pem)
                    result.private_key_size = len(alice_private_pem)
                except Exception as e:
                    log_progress(f"Warning: Could not calculate key sizes: {e}")
                    result.public_key_size = 0
                    result.private_key_size = 0

            # Alice computes shared secret avec timer précis
            with result.encrypt_timer.measure():
                alice_shared_key = alice_private_key.exchange(ec.ECDH(), bob_public_key)

            # Bob computes shared secret avec timer précis
            with result.decrypt_timer.measure():
                bob_shared_key = bob_private_key.exchange(ec.ECDH(), alice_public_key)

            # Verify shared secrets match
            if alice_shared_key != bob_shared_key:
                raise ValueError("ECDH shared secrets don't match!")

            # Set shared secret size
            if run == 0:
                result.shared_secret_size_bytes = len(alice_shared_key)
                result.data_size = len(alice_shared_key)

        # ✅ CORRECTION: Affichage sécurisé des résultats
        log_progress(f"Results for {algorithm_name}:")
        log_progress(
            f"    Key Generation: {result.keygen_avg:.6f}s +/- {result.keygen_std:.6f}s"
        )
        log_progress(
            f"    ECDH Operation: {result.encrypt_avg:.6f}s +/- {result.encrypt_std:.6f}s"
        )

        # Afficher les tailles seulement si disponibles
        if result.public_key_size > 0:
            log_progress(f"    Public Key:     {result.public_key_size} bytes")
        if result.private_key_size > 0:
            log_progress(f"    Private Key:    {result.private_key_size} bytes")
        if result.shared_secret_size_bytes > 0:
            log_progress(f"    Shared Secret:  {result.shared_secret_size_bytes} bytes")

        log_progress("")

    except Exception as e:
        log_progress(f"Error benchmarking {algorithm_name}: {str(e)}")
        return None

    return result


def benchmark_liboqs_kem(kem_name, num_runs, input_manager):
    """Benchmark liboqs KEM algorithm"""
    result = BenchmarkResult(kem_name, "Post-Quantum", "KEM")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"Benchmarking KEM: {kem_name}")

    try:
        for run in range(num_runs):
            log_progress("", run + 1, num_runs)

            try:
                # Initialize KEM
                kem = oqs.KeyEncapsulation(kem_name)

                # Key generation avec timer précis
                with result.keygen_timer.measure():
                    public_key = kem.generate_keypair()
                    secret_key = kem.export_secret_key()

                # Encapsulation avec timer précis
                with result.encrypt_timer.measure():
                    ciphertext, shared_secret_enc = kem.encap_secret(public_key)

                # Decapsulation avec timer précis
                with result.decrypt_timer.measure():
                    shared_secret_dec = kem.decap_secret(ciphertext)

                # Verify correctness
                if shared_secret_enc != shared_secret_dec:
                    log_progress(f"Error in run {run + 1}: Shared secrets don't match")
                    continue

                # Get sizes (first successful run)
                if run == 0:
                    result.public_key_size = len(public_key)
                    result.private_key_size = len(secret_key)
                    result.ciphertext_size = len(ciphertext)
                    result.ciphertext_size_bytes = len(ciphertext)
                    result.shared_secret_size_bytes = len(shared_secret_enc)
                    result.ciphertext_overhead_bytes = len(ciphertext) - len(
                        shared_secret_enc
                    )
                    result.data_size = len(shared_secret_enc)

            except Exception as e:
                log_progress(f"Error in run {run + 1}: {str(e)}")
                continue

    except Exception as e:
        log_progress(f"Error benchmarking {kem_name}: {str(e)}")
        return None

    result.display_results()
    return result


def benchmark_liboqs_sig(sig_name, num_runs, input_manager):
    """Benchmark liboqs signature algorithm"""
    result = BenchmarkResult(sig_name, "Post-Quantum", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes
    result.data_size = input_manager.size_bytes

    log_progress(f"Benchmarking Signature: {sig_name}")

    try:
        for run in range(num_runs):
            log_progress("", run + 1, num_runs)

            try:
                # Initialize signature scheme
                sig = oqs.Signature(sig_name)

                # Key generation avec timer précis
                with result.keygen_timer.measure():
                    public_key = sig.generate_keypair()
                    secret_key = sig.export_secret_key()

                # Signing avec timer précis
                with result.sign_timer.measure():
                    signature = sig.sign(input_manager.data)

                # Verification avec timer précis
                with result.verify_timer.measure():
                    is_valid = sig.verify(input_manager.data, signature, public_key)

                # Verify correctness
                if not is_valid:
                    log_progress(
                        f"Error in run {run + 1}: Signature verification failed"
                    )
                    continue

                # Get sizes (first successful run)
                if run == 0:
                    result.public_key_size = len(public_key)
                    result.private_key_size = len(secret_key)
                    result.signature_size = len(signature)
                    # For signatures, KEM fields should be 0
                    result.ciphertext_size_bytes = 0
                    result.shared_secret_size_bytes = 0
                    result.ciphertext_overhead_bytes = 0

            except Exception as e:
                log_progress(f"Error in run {run + 1}: {str(e)}")
                continue

    except Exception as e:
        log_progress(f"Error benchmarking {sig_name}: {str(e)}")
        return None

    result.display_results()
    return result


def run_classical_benchmarks(algorithms, num_runs, input_manager):
    """Run classical cryptography benchmarks"""
    if not HAS_CRYPTOGRAPHY:
        log_progress(
            "Skipping classical benchmarks - cryptography library not available"
        )
        return

    log_progress("\n=== Classical Cryptography Benchmarks ===")

    classical_algs = algorithms.get("classical", [])
    should_run_all = "all" in classical_algs
    should_run_kem = should_run_all or "kem" in classical_algs
    should_run_sig = should_run_all or "signature" in classical_algs

    if should_run_kem:
        log_progress("\n--- Key Encapsulation Mechanisms (KEM) ---")

        # RSA KEM - now includes 4096
        for key_size in [2048, 3072, 4096]:
            try:
                result = benchmark_rsa_kem(key_size, num_runs, input_manager)
                if result:
                    results.append(result)
            except Exception as e:
                log_progress(f"Error benchmarking RSA-KEM-{key_size}: {e}")

        # ECDH - now includes P-521
        for curve_name in ["SECP256R1", "SECP384R1", "SECP521R1"]:
            try:
                result = benchmark_ecdh(curve_name, num_runs, input_manager)
                if result:
                    results.append(result)
            except Exception as e:
                log_progress(f"Error benchmarking ECDH-{curve_name}: {e}")

    if should_run_sig:
        log_progress("\n--- Digital Signatures ---")

        # RSA-PSS - now includes 4096
        for key_size in [2048, 3072, 4096]:
            try:
                result = benchmark_rsa_pss(key_size, num_runs, input_manager)
                if result:
                    results.append(result)
            except Exception as e:
                log_progress(f"Error benchmarking RSA-PSS-{key_size}: {e}")

        # Ed25519
        try:
            result = benchmark_ed25519(num_runs, input_manager)
            if result:
                results.append(result)
        except Exception as e:
            log_progress(f"Error benchmarking Ed25519: {e}")


def run_postquantum_benchmarks(algorithms, num_runs, input_manager):
    """Run post-quantum cryptography benchmarks"""
    log_progress("\n=== Post-Quantum Cryptography Benchmarks ===")

    pq_algs = algorithms.get("postQuantum", [])
    should_run_all = "all" in pq_algs
    should_run_kem = should_run_all or "kem" in pq_algs
    should_run_sig = should_run_all or "signature" in pq_algs

    # liboqs-python Implementation
    if HAS_OQS:
        log_progress("\n--- liboqs-python Implementation ---")

        if should_run_kem:
            kem_algs = ["Kyber512", "Kyber768", "Kyber1024"]
            for alg in kem_algs:
                try:
                    result = benchmark_liboqs_kem(alg, num_runs, input_manager)
                    if result:
                        results.append(result)
                except Exception as e:
                    log_progress(f"Error benchmarking {alg}: {e}")

        if should_run_sig:
            sig_algs = [
                "Dilithium2",
                "Dilithium3",
                "Dilithium5",
                "Falcon-512",
                "Falcon-1024",
                "SPHINCS+-SHA2-128f-simple",
                "SPHINCS+-SHA2-256f-simple",
                "SPHINCS+-SHAKE-128f-simple",
            ]
            for alg in sig_algs:
                try:
                    result = benchmark_liboqs_sig(alg, num_runs, input_manager)
                    if result:
                        results.append(result)
                except Exception as e:
                    log_progress(f"Error benchmarking {alg}: {e}")
    else:
        log_progress("liboqs-python not available, skipping liboqs implementations")


def export_results_to_csv(output_dir, prefix):
    """Export results to CSV with error handling - VERSION CORRIGÉE COMPLÈTE"""

    if not results:
        log_progress("No results to export")
        return None

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_filename = f"{prefix}_{timestamp}.csv"
    csv_path = os.path.join(output_dir, csv_filename)

    try:
        # Créer le dossier de sortie
        os.makedirs(output_dir, exist_ok=True)

        # Headers for CSV - ORDRE EXACT REQUIS PAR LE BACKEND
        headers = [
            "algorithm",
            "type",
            "subtype",
            "language",
            "input_type",
            "input_size_bytes",
            "data_size",
            "keygen_avg",
            "keygen_std",
            "sign_avg",
            "sign_std",
            "verify_avg",
            "verify_std",
            "encrypt_avg",
            "encrypt_std",
            "decrypt_avg",
            "decrypt_std",
            "public_key_size",
            "private_key_size",
            "signature_size",
            "ciphertext_size",
            "ciphertext_size_bytes",
            "shared_secret_size_bytes",
            "ciphertext_overhead_bytes",
        ]

        with open(csv_path, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(headers)

            for result in results:
                if result:  # Vérifier que result n'est pas None
                    # Utiliser to_dict() pour la nouvelle classe BenchmarkResult
                    row_data = result.to_dict()

                    # Construire la ligne CSV dans l'ordre exact des headers
                    row = []
                    for header in headers:
                        value = row_data.get(header, 0)

                        # Conversion de type pour assurer la compatibilité
                        if isinstance(value, (int, float)):
                            if header.endswith("_avg") or header.endswith("_std"):
                                # Formater les nombres flottants avec 6 décimales
                                row.append(f"{float(value):.6f}")
                            else:
                                # Entiers (tailles, etc.)
                                row.append(str(int(value)))
                        else:
                            # Strings (algorithm, type, etc.)
                            row.append(str(value))

                    writer.writerow(row)

        # Vérifier que le fichier a été créé
        if os.path.exists(csv_path):
            file_size = os.path.getsize(csv_path)
            log_progress(f"Results exported to {csv_path} ({file_size} bytes)")
        else:
            log_progress("Error: CSV file was not created")
            return None

        return csv_path

    except Exception as e:
        log_progress(f"Error exporting results: {str(e)}")
        import traceback

        log_progress(f"Traceback: {traceback.format_exc()}")
        return None


def export_input_info(output_dir, prefix):
    """Export input information to JSON file"""

    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        json_filename = f"input_info_{timestamp}.json"
        json_path = os.path.join(output_dir, json_filename)

        # Informations sur les données d'entrée
        input_info = {
            "source_type": test_data_info.get("source_type", "generated"),
            "size_bytes": test_data_info.get("size_bytes", 0),
            "source_info": test_data_info.get("source_info", {}),
            "timestamp": datetime.now().isoformat(),
            "platform": sys.platform,
            "runtime": "Python",
            "python_version": sys.version,
        }

        with open(json_path, "w", encoding="utf-8") as jsonfile:
            json.dump(input_info, jsonfile, indent=2)

        log_progress(f"Input information exported to {json_path}")
        return json_path

    except Exception as e:
        log_progress(f"Error exporting input info: {str(e)}")
        return None


def main():
    parser = argparse.ArgumentParser(
        description="Cryptographic Benchmarking Suite v2.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--runs", type=int, default=1, help="Number of runs per algorithm (default: 1)"
    )
    parser.add_argument(
        "--algorithms",
        type=str,
        default="classical,postquantum",
        help="Algorithms to benchmark: classical, postquantum, all (default: classical,postquantum)",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="./temp_results",
        help="Output directory for results (default: ./temp_results)",
    )
    parser.add_argument(
        "--prefix",
        type=str,
        default="python_results",
        help="Filename prefix for results (default: python_results)",
    )
    parser.add_argument(
        "--input-file", type=str, help="Input file to use for benchmarking"
    )
    parser.add_argument(
        "--input-text", type=str, help="Input text to use for benchmarking"
    )
    parser.add_argument(
        "--input-size", type=int, help="Size of generated test data in bytes"
    )
    parser.add_argument(
        "--data-type",
        type=str,
        default="text",
        choices=["text", "random", "zero"],
        help="Type of generated test data (default: text)",
    )

    args = parser.parse_args()

    log_progress("Starting Cryptographic Benchmarks v2.0 - Windows Edition")
    log_progress(f"Python version: {sys.version}")
    log_progress(f"Platform: {sys.platform}")
    log_progress(f"Working directory: {os.getcwd()}")
    log_progress(f"Number of runs per algorithm: {args.runs}")
    log_progress(f"Algorithms: {args.algorithms}")
    log_progress(f"Output directory: {args.output_dir}")

    # Setup output directory
    try:
        output_dir = setup_output_directory(args.output_dir)
        log_progress(f"Output directory ready: {output_dir}")
    except Exception as e:
        log_progress(f"Error setting up output directory: {e}")
        sys.exit(1)

    # Generate test data
    input_manager = InputManager()

    try:
        if args.input_file:
            input_manager.load_from_file(args.input_file)
        elif args.input_text:
            input_manager.load_from_text(args.input_text)
        elif args.input_size:
            input_manager.generate_test_data(args.input_size, args.data_type)
        else:
            input_manager.generate_test_data(1000, "text")

        # Store input information
        test_data_info.update(
            {
                "source_type": input_manager.source_type,
                "size_bytes": input_manager.size_bytes,
                "source_info": input_manager.source_info,
                "timestamp": datetime.now().isoformat(),
                "platform": sys.platform,
                "python_version": sys.version,
            }
        )

    except Exception as e:
        log_progress(f"Error setting up input data: {e}")
        sys.exit(1)

    # Check library availability
    log_progress(f"")
    log_progress(f"Library availability:")
    log_progress(f"  cryptography: {'[OK]' if HAS_CRYPTOGRAPHY else '[FAIL]'}")
    log_progress(f"  liboqs-python: {'[OK]' if HAS_OQS else '[FAIL]'}")
    log_progress(f"  quantcrypt: {'[OK]' if HAS_QUANTCRYPT else '[FAIL]'}")

    log_progress(f"")
    log_progress(f"Input data information:")
    log_progress(f"  Source: {input_manager.source_type}")
    log_progress(f"  Size: {input_manager.size_bytes} bytes")

    # Parse algorithms
    algorithms = parse_algorithms(args.algorithms)

    # Run benchmarks
    try:
        if "classical" in algorithms:
            run_classical_benchmarks(algorithms, args.runs, input_manager)

        if "postQuantum" in algorithms:
            run_postquantum_benchmarks(algorithms, args.runs, input_manager)

        # Export results
        if results:
            output_file = export_results_to_csv(output_dir, args.prefix)
            if output_file:
                # Export input info
                export_input_info(output_dir, args.prefix)

                log_progress(f"")
                log_progress(f"[OK] Benchmarks completed successfully!")
                log_progress(f"[OK] {len(results)} algorithms benchmarked")
                log_progress(f"[OK] Results saved to: {output_file}")

                # Calculate total benchmark time
                total_time = sum(
                    (
                        r.keygen_avg
                        + r.sign_avg
                        + r.verify_avg
                        + r.encrypt_avg
                        + r.decrypt_avg
                    )
                    for r in results
                    if r
                )
                log_progress(f"[OK] Total benchmark time: {total_time:.3f}s")
                log_progress(
                    f"[OK] Input data: {input_manager.source_type} ({input_manager.size_bytes} bytes)"
                )

                # Get file size for verification
                try:
                    file_size = os.path.getsize(output_file)
                    log_progress(f"[OK] Final file verification: {file_size} bytes")
                except:
                    pass
            else:
                log_progress("[FAIL] Failed to export results")
                sys.exit(1)
        else:
            log_progress("No algorithms benchmarked successfully")
            sys.exit(1)

    except Exception as e:
        log_progress(f"Error during benchmarking: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()

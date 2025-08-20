#!/usr/bin/env python3
"""
Enhanced Cryptographic Benchmarking Suite v2.0
Supports both Classical and Post-Quantum algorithms
Compatible with webapp backend - Windows Optimized Version
CORRECTED: RSA-KEM implementation and BenchmarkResult structure
"""

import os
import sys
import json
import csv
import time
import hashlib
import argparse
import statistics
from datetime import datetime
from pathlib import Path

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


class BenchmarkResult:
    """Stores benchmark results for a single algorithm"""

    def __init__(self, algorithm, algorithm_type="Unknown", subtype=""):
        self.algorithm = algorithm
        self.type = algorithm_type
        self.subtype = subtype
        self.language = "Python"
        self.input_type = "unknown"
        self.input_size_bytes = 0

        # Timing results
        self.keygen_times = []
        self.sign_times = []
        self.verify_times = []
        self.encrypt_times = []
        self.decrypt_times = []

        # Size results
        self.public_key_size = 0
        self.private_key_size = 0
        self.signature_size = 0
        self.ciphertext_size = 0
        self.data_size = 0
        # CORRECTION: Nouveaux champs pour KEM
        self.ciphertext_size_bytes = 0
        self.shared_secret_size_bytes = 0
        self.ciphertext_overhead_bytes = 0

    def add_timing(self, operation, duration):
        """Add timing measurement for an operation"""
        if operation == "keygen":
            self.keygen_times.append(duration)
        elif operation == "sign":
            self.sign_times.append(duration)
        elif operation == "verify":
            self.verify_times.append(duration)
        elif operation == "encrypt":
            self.encrypt_times.append(duration)
        elif operation == "decrypt":
            self.decrypt_times.append(duration)

    def calculate_stats(self):
        """Calculate statistics for all operations"""
        stats = {}

        for op, times in [
            ("keygen", self.keygen_times),
            ("sign", self.sign_times),
            ("verify", self.verify_times),
            ("encrypt", self.encrypt_times),
            ("decrypt", self.decrypt_times),
        ]:
            if times:
                stats[f"{op}_avg"] = statistics.mean(times)
                stats[f"{op}_std"] = statistics.stdev(times) if len(times) > 1 else 0.0
            else:
                stats[f"{op}_avg"] = None
                stats[f"{op}_std"] = None

        return stats

    def display_results(self):
        """Display formatted results"""
        stats = self.calculate_stats()

        log_progress(f"Results for {self.algorithm}:")

        if self.subtype == "KEM":
            if self.data_size > 0:
                log_progress(f"    Data size:      {self.data_size} bytes")
            log_progress(
                f"    Key Generation: {stats['keygen_avg']:.6f}s +/- {stats['keygen_std']:.6f}s"
            )
            log_progress(
                f"    Encapsulation:  {stats['encrypt_avg']:.6f}s +/- {stats['encrypt_std']:.6f}s"
            )
            log_progress(
                f"    Decapsulation:  {stats['decrypt_avg']:.6f}s +/- {stats['decrypt_std']:.6f}s"
            )
            log_progress(f"    Public Key:     {self.public_key_size} bytes")
            log_progress(f"    Private Key:    {self.private_key_size} bytes")
            log_progress(f"    Ciphertext:     {self.ciphertext_size} bytes")
            if (
                hasattr(self, "shared_secret_size_bytes")
                and self.shared_secret_size_bytes > 0
            ):
                log_progress(
                    f"    Shared Secret:  {self.shared_secret_size_bytes} bytes"
                )
                log_progress(
                    f"    Overhead:       {self.ciphertext_overhead_bytes} bytes"
                )
        else:  # Signature
            log_progress(f"    Data signed:    {self.input_size_bytes} bytes")
            log_progress(
                f"    Key Generation: {stats['keygen_avg']:.6f}s +/- {stats['keygen_std']:.6f}s"
            )
            log_progress(
                f"    Signing:        {stats['sign_avg']:.6f}s +/- {stats['sign_std']:.6f}s"
            )
            log_progress(
                f"    Verification:   {stats['verify_avg']:.6f}s +/- {stats['verify_std']:.6f}s"
            )
            log_progress(f"    Public Key:     {self.public_key_size} bytes")
            log_progress(f"    Private Key:    {self.private_key_size} bytes")
            log_progress(f"    Signature:      {self.signature_size} bytes")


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
    """Benchmark RSA-KEM (corrected implementation)"""

    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import serialization
    import os

    result = BenchmarkResult(f"RSA-KEM-{key_size}", "Classical", "KEM")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    # Fixed 32-byte shared secret for KEM
    shared_secret_size = 32
    result.shared_secret_size_bytes = shared_secret_size
    result.data_size = shared_secret_size

    log_progress(f"Benchmarking KEM: RSA-KEM-{key_size}")
    log_progress(f"  Using shared secret size: {shared_secret_size} bytes")

    for run in range(num_runs):
        log_progress("")

        # Key Generation
        start_time = time.time()
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
        public_key = private_key.public_key()
        result.add_timing("keygen", time.time() - start_time)

        # Calculate key sizes on first run
        if run == 0:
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

        # KEM Encapsulation: Generate random 32-byte key and encrypt it
        shared_secret = os.urandom(shared_secret_size)

        start_time = time.time()
        ciphertext = public_key.encrypt(
            shared_secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        result.add_timing("encrypt", time.time() - start_time)

        # Calculate ciphertext sizes on first run
        if run == 0:
            result.ciphertext_size = len(ciphertext)
            result.ciphertext_size_bytes = len(ciphertext)
            result.ciphertext_overhead_bytes = len(ciphertext) - shared_secret_size

        # KEM Decapsulation
        start_time = time.time()
        decrypted_secret = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        result.add_timing("decrypt", time.time() - start_time)

        # Verify shared secret
        if shared_secret != decrypted_secret:
            log_progress(f"Error: RSA-KEM shared secret mismatch!")
            continue

    result.display_results()
    return result


def benchmark_rsa_pss(key_size, num_runs, input_manager):
    """Benchmark RSA-PSS Digital Signature"""
    result = BenchmarkResult(f"RSA-PSS-{key_size}", "Classical", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"\nBenchmarking Signature: RSA-PSS-{key_size}")

    for run in range(num_runs):
        log_progress("", run + 1, num_runs)

        try:
            # Key generation
            start = time.time()
            private_key = rsa.generate_private_key(
                public_exponent=65537, key_size=key_size, backend=default_backend()
            )
            public_key = private_key.public_key()
            result.add_timing("keygen", time.time() - start)

            # Get key sizes (first successful run)
            if run == 0:
                private_bytes = private_key.private_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                public_bytes = public_key.public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                result.private_key_size = len(private_bytes)
                result.public_key_size = len(public_bytes)

            # Signing
            start = time.time()
            signature = private_key.sign(
                input_manager.data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            result.add_timing("sign", time.time() - start)

            # Verification
            start = time.time()
            public_key.verify(
                signature,
                input_manager.data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            result.add_timing("verify", time.time() - start)

            if run == 0:
                result.signature_size = len(signature)
                # For signatures, KEM fields should be 0
                result.ciphertext_size_bytes = 0
                result.shared_secret_size_bytes = 0
                result.ciphertext_overhead_bytes = 0

        except Exception as e:
            log_progress(f"Error in run {run + 1}: {str(e)}")
            continue

    result.display_results()
    return result


def benchmark_ed25519(num_runs, input_manager):
    """Benchmark Ed25519 Digital Signature"""
    result = BenchmarkResult("Ed25519", "Classical", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"\nBenchmarking Signature: Ed25519")

    for run in range(num_runs):
        log_progress("", run + 1, num_runs)

        try:
            # Key generation
            start = time.time()
            private_key = ed25519.Ed25519PrivateKey.generate()
            public_key = private_key.public_key()
            result.add_timing("keygen", time.time() - start)

            # Get key sizes (first successful run)
            if run == 0:
                private_bytes = private_key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                public_bytes = public_key.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                result.private_key_size = len(private_bytes)
                result.public_key_size = len(public_bytes)

            # Signing
            start = time.time()
            signature = private_key.sign(input_manager.data)
            result.add_timing("sign", time.time() - start)

            # Verification
            start = time.time()
            public_key.verify(signature, input_manager.data)
            result.add_timing("verify", time.time() - start)

            if run == 0:
                result.signature_size = len(signature)
                # For signatures, KEM fields should be 0
                result.ciphertext_size_bytes = 0
                result.shared_secret_size_bytes = 0
                result.ciphertext_overhead_bytes = 0

        except Exception as e:
            log_progress(f"Error in run {run + 1}: {str(e)}")
            continue

    result.display_results()
    return result


def benchmark_ecdh(curve_name, num_runs, input_manager):
    """Benchmark ECDH Key Exchange"""
    result = BenchmarkResult(f"ECDH-{curve_name}", "Classical", "KEM")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"\nBenchmarking Key Exchange: ECDH-{curve_name}")

    # Map curve names to curve objects
    curve_map = {
        "SECP256R1": ec.SECP256R1(),
        "SECP384R1": ec.SECP384R1(),
        "SECP521R1": ec.SECP521R1(),
    }

    if curve_name not in curve_map:
        log_progress(f"Error: Unsupported curve {curve_name}")
        return None

    curve = curve_map[curve_name]

    for run in range(num_runs):
        log_progress("", run + 1, num_runs)

        try:
            # Key generation for Alice
            start = time.time()
            private_key_alice = ec.generate_private_key(curve, default_backend())
            public_key_alice = private_key_alice.public_key()
            keygen_time_alice = time.time() - start

            # Key generation for Bob
            start = time.time()
            private_key_bob = ec.generate_private_key(curve, default_backend())
            public_key_bob = private_key_bob.public_key()
            keygen_time_bob = time.time() - start

            # Average keygen time
            result.add_timing("keygen", (keygen_time_alice + keygen_time_bob) / 2)

            # Get key sizes (first successful run)
            if run == 0:
                private_bytes = private_key_alice.private_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                public_bytes = public_key_alice.public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                result.private_key_size = len(private_bytes)
                result.public_key_size = len(public_bytes)

            # Key exchange (Alice)
            start = time.time()
            shared_secret_alice = private_key_alice.exchange(ec.ECDH(), public_key_bob)
            exchange_time_alice = time.time() - start

            # Key exchange (Bob)
            start = time.time()
            shared_secret_bob = private_key_bob.exchange(ec.ECDH(), public_key_alice)
            exchange_time_bob = time.time() - start

            # Average exchange time
            result.add_timing("encrypt", (exchange_time_alice + exchange_time_bob) / 2)

            # Verify shared secrets match
            if shared_secret_alice != shared_secret_bob:
                log_progress(f"Error in run {run + 1}: Shared secrets don't match")
                continue

            if run == 0:
                shared_secret_size = len(shared_secret_alice)
                result.shared_secret_size_bytes = shared_secret_size
                result.ciphertext_size_bytes = (
                    shared_secret_size  # For ECDH, shared secret is the "ciphertext"
                )
                result.ciphertext_overhead_bytes = 0  # No overhead for ECDH

        except Exception as e:
            log_progress(f"Error in run {run + 1}: {str(e)}")
            continue

    result.display_results()
    return result


def benchmark_liboqs_kem(kem_name, num_runs, input_manager):
    """Benchmark liboqs KEM algorithm"""
    result = BenchmarkResult(kem_name, "Post-Quantum", "KEM")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"\nBenchmarking KEM: {kem_name}")

    for run in range(num_runs):
        log_progress("", run + 1, num_runs)

        try:
            # Initialize KEM
            kem = oqs.KeyEncapsulation(kem_name)

            # Key generation
            start = time.time()
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
            result.add_timing("keygen", time.time() - start)

            # Encapsulation
            start = time.time()
            ciphertext, shared_secret_enc = kem.encap_secret(public_key)
            result.add_timing("encrypt", time.time() - start)

            # Decapsulation
            start = time.time()
            shared_secret_dec = kem.decap_secret(ciphertext)
            result.add_timing("decrypt", time.time() - start)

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

        except Exception as e:
            log_progress(f"Error in run {run + 1}: {str(e)}")
            continue

    result.display_results()
    return result


def benchmark_liboqs_sig(sig_name, num_runs, input_manager):
    """Benchmark liboqs signature algorithm"""
    result = BenchmarkResult(sig_name, "Post-Quantum", "Signature")
    result.input_type = input_manager.source_type
    result.input_size_bytes = input_manager.size_bytes

    log_progress(f"\nBenchmarking Signature: {sig_name}")

    for run in range(num_runs):
        log_progress("", run + 1, num_runs)

        try:
            # Initialize signature scheme
            sig = oqs.Signature(sig_name)

            # Key generation
            start = time.time()
            public_key = sig.generate_keypair()
            secret_key = sig.export_secret_key()
            result.add_timing("keygen", time.time() - start)

            # Signing
            start = time.time()
            signature = sig.sign(input_manager.data)
            result.add_timing("sign", time.time() - start)

            # Verification
            start = time.time()
            is_valid = sig.verify(input_manager.data, signature, public_key)
            result.add_timing("verify", time.time() - start)

            # Verify correctness
            if not is_valid:
                log_progress(f"Error in run {run + 1}: Signature verification failed")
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


def export_results(output_dir, filename_prefix):
    """Export benchmark results to CSV"""
    if not results:
        log_progress("No results to export")
        return None

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_filename = f"{filename_prefix}_{timestamp}.csv"
    csv_path = Path(output_dir) / csv_filename

    fieldnames = [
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

    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for result in results:
                stats = result.calculate_stats()

                row = {
                    "algorithm": result.algorithm,
                    "type": result.type,
                    "subtype": result.subtype,
                    "language": result.language,
                    "input_type": result.input_type,
                    "input_size_bytes": result.input_size_bytes,
                    "data_size": result.data_size,
                    "public_key_size": result.public_key_size,
                    "private_key_size": result.private_key_size,
                    "signature_size": result.signature_size,
                    "ciphertext_size": result.ciphertext_size,
                    "ciphertext_size_bytes": result.ciphertext_size_bytes,
                    "shared_secret_size_bytes": result.shared_secret_size_bytes,
                    "ciphertext_overhead_bytes": result.ciphertext_overhead_bytes,
                    **stats,
                }
                writer.writerow(row)

        file_size = csv_path.stat().st_size
        log_progress(f"Results exported to {csv_path} ({file_size} bytes)")

        # Export input information
        json_filename = f"input_info_{timestamp}.json"
        json_path = Path(output_dir) / json_filename

        with open(json_path, "w", encoding="utf-8") as jsonfile:
            json.dump(test_data_info, jsonfile, indent=2)

        log_progress(f"Input information exported to {json_path}")

        return str(csv_path)

    except Exception as e:
        log_progress(f"Error exporting results: {e}")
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
            output_file = export_results(output_dir, args.prefix)
            if output_file:
                log_progress(f"")
                log_progress(f"[OK] Benchmarks completed successfully!")
                log_progress(f"[OK] {len(results)} algorithms benchmarked")
                log_progress(f"[OK] Results saved to: {output_file}")

                # Calculate total benchmark time
                total_time = 0
                for result in results:
                    stats = result.calculate_stats()
                    total_time += stats.get("keygen_avg", 0) or 0
                    total_time += stats.get("sign_avg", 0) or 0
                    total_time += stats.get("verify_avg", 0) or 0
                    total_time += stats.get("encrypt_avg", 0) or 0
                    total_time += stats.get("decrypt_avg", 0) or 0

                log_progress(f"[OK] Total benchmark time: {total_time:.3f}s")
                log_progress(
                    f"[OK] Input data: {input_manager.source_type} ({input_manager.size_bytes} bytes)"
                )

                # Get file size for verification
                try:
                    file_size = Path(output_file).stat().st_size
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

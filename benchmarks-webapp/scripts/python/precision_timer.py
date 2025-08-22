#!/usr/bin/env python3
"""
Precision Timer Module for Cryptographic Benchmarks - Minimal Version
Contains only the components actually used by webapp_runner.py
"""

import timeit
import statistics
from contextlib import contextmanager
from typing import List, Tuple


class PrecisionTimer:
    """High-precision timer for fast cryptographic operations"""

    def __init__(self, name: str = "Timer"):
        self.name = name
        self.measurements: List[float] = []
        self._min_duration = 1e-9  # 1 nanosecond minimum

    @contextmanager
    def measure(self):
        """Context manager for precise timing measurements"""
        start = timeit.default_timer()
        try:
            yield
        finally:
            end = timeit.default_timer()
            duration = max(end - start, self._min_duration)
            self.measurements.append(duration)

    def add_measurement(self, duration: float):
        """Add a manual timing measurement"""
        self.measurements.append(max(duration, self._min_duration))

    def get_stats(self) -> Tuple[float, float]:
        """Calculate basic statistics - returns (mean, std_deviation)"""
        if not self.measurements:
            return 0.0, 0.0

        avg = statistics.mean(self.measurements)

        if len(self.measurements) > 1:
            std = statistics.stdev(self.measurements)
        else:
            std = 0.0

        return avg, std


class BenchmarkResult:
    """Enhanced benchmark result storage with precision timers"""

    def __init__(self, algorithm: str, algorithm_type: str, subtype: str):
        self.algorithm = algorithm
        self.type = algorithm_type
        self.subtype = subtype
        self.language = "Python"

        # High-precision timers for each cryptographic operation
        self.keygen_timer = PrecisionTimer("KeyGen")
        self.sign_timer = PrecisionTimer("Sign")
        self.verify_timer = PrecisionTimer("Verify")
        self.encrypt_timer = PrecisionTimer("Encrypt")
        self.decrypt_timer = PrecisionTimer("Decrypt")

        # Cache for computed statistics
        self._stats_cache = {}

        # Cryptographic artifact sizes
        self.public_key_size = 0
        self.private_key_size = 0
        self.signature_size = 0
        self.ciphertext_size = 0
        self.ciphertext_size_bytes = 0
        self.shared_secret_size_bytes = 0
        self.ciphertext_overhead_bytes = 0

        # Input data metadata
        self.input_type = "generated"
        self.input_size_bytes = 0
        self.data_size = 0

    def _get_timer_stats(self, operation: str) -> Tuple[float, float]:
        """Get timer statistics with caching"""
        cache_key = f"{operation}_stats"
        if cache_key not in self._stats_cache:
            timer = getattr(self, f"{operation}_timer", None)
            if timer:
                self._stats_cache[cache_key] = timer.get_stats()
            else:
                self._stats_cache[cache_key] = (0.0, 0.0)
        return self._stats_cache[cache_key]

    # Properties for backward compatibility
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
        """Convert to dictionary for CSV/JSON export"""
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

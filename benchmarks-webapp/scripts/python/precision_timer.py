#!/usr/bin/env python3
"""
Precision Timer Module for Cryptographic Benchmarks
Créé pour améliorer la précision des mesures de temps dans les benchmarks crypto
"""

import time
import timeit
import statistics
from contextlib import contextmanager
from typing import List, Tuple, Optional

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
    
    def get_detailed_stats(self) -> dict:
        """Retourne des statistiques détaillées"""
        if not self.measurements:
            return {
                'count': 0, 'mean': 0.0, 'std': 0.0,
                'min': 0.0, 'max': 0.0, 'median': 0.0
            }
        
        return {
            'count': len(self.measurements),
            'mean': statistics.mean(self.measurements),
            'std': statistics.stdev(self.measurements) if len(self.measurements) > 1 else 0.0,
            'min': min(self.measurements),
            'max': max(self.measurements),
            'median': statistics.median(self.measurements)
        }
    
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
        return self._get_timer_stats('keygen')[0]

    @property
    def keygen_std(self) -> float:
        return self._get_timer_stats('keygen')[1]

    @property
    def sign_avg(self) -> float:
        return self._get_timer_stats('sign')[0]

    @property
    def sign_std(self) -> float:
        return self._get_timer_stats('sign')[1]

    @property
    def verify_avg(self) -> float:
        return self._get_timer_stats('verify')[0]

    @property
    def verify_std(self) -> float:
        return self._get_timer_stats('verify')[1]

    @property
    def encrypt_avg(self) -> float:
        return self._get_timer_stats('encrypt')[0]

    @property
    def encrypt_std(self) -> float:
        return self._get_timer_stats('encrypt')[1]

    @property
    def decrypt_avg(self) -> float:
        return self._get_timer_stats('decrypt')[0]

    @property
    def decrypt_std(self) -> float:
        return self._get_timer_stats('decrypt')[1]

    def get_summary(self) -> dict:
        """Obtenir un résumé des résultats"""
        return {
            'algorithm': self.algorithm,
            'type': self.type,
            'subtype': self.subtype,
            'language': self.language,
            'measurements': {
                'keygen': self.keygen_timer.get_detailed_stats(),
                'sign': self.sign_timer.get_detailed_stats(),
                'verify': self.verify_timer.get_detailed_stats(),
                'encrypt': self.encrypt_timer.get_detailed_stats(),
                'decrypt': self.decrypt_timer.get_detailed_stats(),
            },
            'sizes': {
                'public_key': self.public_key_size,
                'private_key': self.private_key_size,
                'signature': self.signature_size,
                'ciphertext': self.ciphertext_size,
                'shared_secret': self.shared_secret_size_bytes,
                'overhead': self.ciphertext_overhead_bytes,
            }
        }

    def to_dict(self) -> dict:
        """Convertir en dictionnaire pour export CSV/JSON"""
        return {
            'algorithm': self.algorithm,
            'type': self.type,
            'subtype': self.subtype,
            'language': self.language,
            'input_type': self.input_type,
            'input_size_bytes': self.input_size_bytes,
            'data_size': self.data_size,
            'keygen_avg': self.keygen_avg,
            'keygen_std': self.keygen_std,
            'sign_avg': self.sign_avg,
            'sign_std': self.sign_std,
            'verify_avg': self.verify_avg,
            'verify_std': self.verify_std,
            'encrypt_avg': self.encrypt_avg,
            'encrypt_std': self.encrypt_std,
            'decrypt_avg': self.decrypt_avg,
            'decrypt_std': self.decrypt_std,
            'public_key_size': self.public_key_size,
            'private_key_size': self.private_key_size,
            'signature_size': self.signature_size,
            'ciphertext_size': self.ciphertext_size,
            'ciphertext_size_bytes': self.ciphertext_size_bytes,
            'shared_secret_size_bytes': self.shared_secret_size_bytes,
            'ciphertext_overhead_bytes': self.ciphertext_overhead_bytes,
        }


# Fonctions utilitaires pour la compatibilité
def time_operation(operation_func, *args, **kwargs) -> Tuple[float, any]:
    """
    Mesurer le temps d'une opération et retourner (durée, résultat)
    
    Usage:
        duration, result = time_operation(some_crypto_function, param1, param2)
    """
    start = timeit.default_timer()
    result = operation_func(*args, **kwargs)
    duration = timeit.default_timer() - start
    return duration, result


@contextmanager
def measure_time(timer: Optional[PrecisionTimer] = None):
    """
    Context manager pour mesurer le temps
    
    Usage:
        with measure_time() as duration:
            # opération cryptographique
            pass
        print(f"Durée: {duration.get():.6f}s")
    """
    class DurationCapture:
        def __init__(self):
            self.duration = 0.0
        
        def get(self):
            return self.duration
    
    capture = DurationCapture()
    start = timeit.default_timer()
    
    try:
        yield capture
    finally:
        capture.duration = timeit.default_timer() - start
        if timer:
            timer.add_measurement(capture.duration)


# Example d'utilisation améliorée
def benchmark_example_with_precision_timer():
    """Exemple d'utilisation du timer de précision"""
    
    result = BenchmarkResult("Example-Algorithm", "Test", "Example")
    
    # Méthode 1: Context manager
    for i in range(10):
        with result.keygen_timer.measure():
            time.sleep(0.001)  # Simulation d'une opération crypto
    
    # Méthode 2: Mesure manuelle
    for i in range(10):
        start = timeit.default_timer()
        time.sleep(0.001)  # Simulation
        duration = timeit.default_timer() - start
        result.sign_timer.add_measurement(duration)
    
    # Méthode 3: Fonction utilitaire
    for i in range(10):
        duration, _ = time_operation(time.sleep, 0.001)
        result.verify_timer.add_measurement(duration)
    
    # Afficher les résultats
    print(f"KeyGen: {result.keygen_avg:.6f}s ± {result.keygen_std:.6f}s")
    print(f"Sign: {result.sign_avg:.6f}s ± {result.sign_std:.6f}s")
    print(f"Verify: {result.verify_avg:.6f}s ± {result.verify_std:.6f}s")


if __name__ == "__main__":
    benchmark_example_with_precision_timer()
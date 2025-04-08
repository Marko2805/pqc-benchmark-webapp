import timeit
import statistics
import csv
import os
import platform
import matplotlib.pyplot as plt
import numpy as np
from datetime import datetime

# Try importing required libraries
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, utils
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    HAS_CRYPTOGRAPHY = True
except ImportError:
    print("Warning: cryptography package not available. Classical algorithms will be skipped.")
    HAS_CRYPTOGRAPHY = False

try:
    from oqs import KeyEncapsulation, Signature
    HAS_OQS = True
except ImportError:
    print("Warning: liboqs-python not available. Post-quantum algorithms will be skipped.")
    HAS_OQS = False

# Constants
NUM_RUNS = 5  # Number of runs for each algorithm
MESSAGE = b"Alice and Bob walk into a cryptography conference. Alice whispers to Bob, \"I just developed an unbreakable encryption scheme!\"Bob replies, \"That's great! Who did you tell?\"Alice says, \"I only told Eve.\"Bob sighs and says, \"Well, now the whole world knows.\""  
OUTPUT_DIR = ".\Python\\results"

# Create output directory if it doesn't exist
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Results storage
results = []

def benchmark_rsa_kem(key_size=2048):
    algorithm_name = f"RSA-KEM-{key_size}"
    print(f"\nBenchmarking {algorithm_name}...")
    
    # Store times
    keygen_times = []
    encrypt_times = []
    decrypt_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size
        )
        public_key = private_key.public_key()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Get key sizes
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Generate a random key to encapsulate (simulate KEM)
        session_key = os.urandom(32)  # 256-bit session key
        
        # Encryption (encapsulation)
        start = timeit.default_timer()
        ciphertext = public_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        encrypt_time = timeit.default_timer() - start
        encrypt_times.append(encrypt_time)
        
        # Decryption (decapsulation)
        start = timeit.default_timer()
        decrypted_key = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        decrypt_time = timeit.default_timer() - start
        decrypt_times.append(decrypt_time)
        
        assert decrypted_key == session_key, "RSA KEM decryption failed!"
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
        "type": "Classical",
        "subtype": "KEM",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": None,
        "sign_std": None,
        "verify_avg": None,
        "verify_std": None,
        "encrypt_avg": statistics.mean(encrypt_times),
        "encrypt_std": statistics.stdev(encrypt_times) if len(encrypt_times) > 1 else 0,
        "decrypt_avg": statistics.mean(decrypt_times),
        "decrypt_std": statistics.stdev(decrypt_times) if len(decrypt_times) > 1 else 0,
        "public_key_size": len(public_bytes),
        "private_key_size": len(private_bytes),
        "signature_size": None,
        "ciphertext_size": len(ciphertext),
        "ciphertext_overhead": len(ciphertext) - len(session_key)
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Encapsulation:  {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Decapsulation:  {result['decrypt_avg']:.6f}s ± {result['decrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_bytes)} bytes")
    print(f"    Private Key:    {len(private_bytes)} bytes")
    print(f"    Ciphertext:     {len(ciphertext)} bytes")
    print(f"    Overhead:       {len(ciphertext) - len(session_key)} bytes")
    
    return result

def benchmark_rsa_pss(key_size=2048):
    algorithm_name = f"RSA-PSS-{key_size}"
    print(f"\nBenchmarking {algorithm_name}...")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size
        )
        public_key = private_key.public_key()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Get key sizes
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Signing
        start = timeit.default_timer()
        signature = private_key.sign(
            MESSAGE,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        try:
            public_key.verify(
                signature,
                MESSAGE,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            verify_time = timeit.default_timer() - start
            verify_times.append(verify_time)
        except Exception as e:
            print(f"  Error verifying RSA-PSS signature: {e}")
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
        "type": "Classical",
        "subtype": "Signature",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": statistics.mean(sign_times) if sign_times else None,
        "sign_std": statistics.stdev(sign_times) if len(sign_times) > 1 else 0,
        "verify_avg": statistics.mean(verify_times) if verify_times else None,
        "verify_std": statistics.stdev(verify_times) if len(verify_times) > 1 else 0,
        "encrypt_avg": None,
        "encrypt_std": None,
        "decrypt_avg": None,
        "decrypt_std": None,
        "public_key_size": len(public_bytes),
        "private_key_size": len(private_bytes),
        "signature_size": len(signature) if 'signature' in locals() else None,
        "ciphertext_size": None,
        "ciphertext_overhead": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_bytes)} bytes")
    print(f"    Private Key:    {len(private_bytes)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_ecdh(curve=ec.SECP256R1):
    algorithm_name = f"ECDH-{curve.name}"
    print(f"\nBenchmarking {algorithm_name}...")
    
    # Store times
    keygen_times = []
    exchange_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation for Alice
        start = timeit.default_timer()
        private_key_alice = ec.generate_private_key(curve)
        public_key_alice = private_key_alice.public_key()
        keygen_time_alice = timeit.default_timer() - start
        
        # Key generation for Bob
        start = timeit.default_timer()
        private_key_bob = ec.generate_private_key(curve)
        public_key_bob = private_key_bob.public_key()
        keygen_time_bob = timeit.default_timer() - start
        
        keygen_times.append((keygen_time_alice + keygen_time_bob) / 2)  # Average of both
        
        # Get key sizes
        private_bytes = private_key_alice.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_bytes = public_key_alice.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Key exchange (Alice)
        start = timeit.default_timer()
        shared_key_alice = private_key_alice.exchange(
            ec.ECDH(), 
            public_key_bob
        )
        exchange_time_alice = timeit.default_timer() - start
        
        # Key exchange (Bob)
        start = timeit.default_timer()
        shared_key_bob = private_key_bob.exchange(
            ec.ECDH(),
            public_key_alice
        )
        exchange_time_bob = timeit.default_timer() - start
        
        exchange_times.append((exchange_time_alice + exchange_time_bob) / 2)  # Average of both
        
        # Verify the shared keys match
        assert shared_key_alice == shared_key_bob, "ECDH key exchange failed!"
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
        "type": "Classical",
        "subtype": "KEM",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": None,
        "sign_std": None,
        "verify_avg": None,
        "verify_std": None,
        "encrypt_avg": statistics.mean(exchange_times),  # Using exchange as encrypt equivalent
        "encrypt_std": statistics.stdev(exchange_times) if len(exchange_times) > 1 else 0,
        "decrypt_avg": None,  # No separate decrypt step in key exchange
        "decrypt_std": None,
        "public_key_size": len(public_bytes),
        "private_key_size": len(private_bytes),
        "signature_size": None,
        "ciphertext_size": None,
        "ciphertext_overhead": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Key Exchange:   {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_bytes)} bytes")
    print(f"    Private Key:    {len(private_bytes)} bytes")
    print(f"    Shared Secret:  {len(shared_key_alice)} bytes")
    
    return result

def benchmark_ed25519():
    algorithm_name = "Ed25519"
    print(f"\nBenchmarking {algorithm_name}...")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Get key sizes
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Signing
        start = timeit.default_timer()
        signature = private_key.sign(MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        try:
            public_key.verify(signature, MESSAGE)
            verify_time = timeit.default_timer() - start
            verify_times.append(verify_time)
        except Exception as e:
            print(f"  Error verifying Ed25519 signature: {e}")
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
        "type": "Classical",
        "subtype": "Signature",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": statistics.mean(sign_times) if sign_times else None,
        "sign_std": statistics.stdev(sign_times) if len(sign_times) > 1 else 0,
        "verify_avg": statistics.mean(verify_times) if verify_times else None,
        "verify_std": statistics.stdev(verify_times) if len(verify_times) > 1 else 0,
        "encrypt_avg": None,
        "encrypt_std": None,
        "decrypt_avg": None,
        "decrypt_std": None,
        "public_key_size": len(public_bytes),
        "private_key_size": len(private_bytes),
        "signature_size": len(signature) if 'signature' in locals() else None,
        "ciphertext_size": None,
        "ciphertext_overhead": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_bytes)} bytes")
    print(f"    Private Key:    {len(private_bytes)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_pq_kem(kem_name):
    print(f"\nBenchmarking KEM: {kem_name}")
    
    # Store times
    keygen_times = []
    encap_times = []
    decap_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Initialize KEM
        kem = KeyEncapsulation(kem_name)
        
        # Key generation
        start = timeit.default_timer()
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Encapsulation
        start = timeit.default_timer()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        encap_time = timeit.default_timer() - start
        encap_times.append(encap_time)
        
        # Decapsulation
        start = timeit.default_timer()
        decrypted_secret = kem.decap_secret(ciphertext)
        decap_time = timeit.default_timer() - start
        decap_times.append(decap_time)
        
        # Verify correctness
        assert shared_secret == decrypted_secret, f"{kem_name} decapsulation failed!"
    
    # Calculate statistics
    result = {
        "algorithm": kem_name,
        "type": "Post-Quantum",
        "subtype": "KEM",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": None,
        "sign_std": None,
        "verify_avg": None,
        "verify_std": None,
        "encrypt_avg": statistics.mean(encap_times),
        "encrypt_std": statistics.stdev(encap_times) if len(encap_times) > 1 else 0,
        "decrypt_avg": statistics.mean(decap_times),
        "decrypt_std": statistics.stdev(decap_times) if len(decap_times) > 1 else 0,
        "public_key_size": len(public_key),
        "private_key_size": len(secret_key),
        "signature_size": None,
        "ciphertext_size": len(ciphertext),
        "ciphertext_overhead": None
    }
    
    results.append(result)
    
    print(f"  Results for {kem_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Encapsulation:  {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Decapsulation:  {result['decrypt_avg']:.6f}s ± {result['decrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Ciphertext:     {len(ciphertext)} bytes")
    print(f"    Shared Secret:  {len(shared_secret)} bytes")
    
    return result

def benchmark_pq_sig(sig_name):
    print(f"\nBenchmarking Signature: {sig_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Initialize signature scheme
        sig = Signature(sig_name)
        
        # Key generation
        start = timeit.default_timer()
        public_key = sig.generate_keypair()
        secret_key = sig.export_secret_key()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = sig.sign(MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        is_valid = sig.verify(MESSAGE, signature, public_key)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
        
        # Verify correctness
        assert is_valid, f"{sig_name} signature verification failed!"
    
    # Calculate statistics
    result = {
        "algorithm": sig_name,
        "type": "Post-Quantum",
        "subtype": "Signature",
        "keygen_avg": statistics.mean(keygen_times),
        "keygen_std": statistics.stdev(keygen_times) if len(keygen_times) > 1 else 0,
        "sign_avg": statistics.mean(sign_times),
        "sign_std": statistics.stdev(sign_times) if len(sign_times) > 1 else 0,
        "verify_avg": statistics.mean(verify_times),
        "verify_std": statistics.stdev(verify_times) if len(verify_times) > 1 else 0,
        "encrypt_avg": None,
        "encrypt_std": None,
        "decrypt_avg": None,
        "decrypt_std": None,
        "public_key_size": len(public_key),
        "private_key_size": len(secret_key),
        "signature_size": len(signature),
        "ciphertext_size": None,
        "ciphertext_overhead": None
    }
    
    results.append(result)
    
    print(f"  Results for {sig_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def export_results():
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Export to CSV
    filename = os.path.join(OUTPUT_DIR, f"crypto_comparison_{timestamp}.csv")
    
    fieldnames = [
        "algorithm", "type", "subtype", 
        "keygen_avg", "keygen_std", 
        "sign_avg", "sign_std", 
        "verify_avg", "verify_std",
        "encrypt_avg", "encrypt_std", 
        "decrypt_avg", "decrypt_std",
        "public_key_size", "private_key_size", 
        "signature_size", "ciphertext_size", "ciphertext_overhead"
    ]
    
    with open(filename, 'w', newline='') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            writer.writerow(result)
    
    print(f"\nResults exported to {filename}")
    
    # Generate charts
    generate_charts(timestamp)
    
def generate_charts(timestamp):
    # Prepare data
    classical_results = [r for r in results if r["type"] == "Classical"]
    pq_results = [r for r in results if r["type"] == "Post-Quantum"]
    
    # Separate signature and KEM/encryption algorithms
    classical_sigs = [r for r in classical_results if r["subtype"] == "Signature"]
    classical_kems = [r for r in classical_results if r["subtype"] == "KEM"]
    pq_sigs = [r for r in pq_results if r["subtype"] == "Signature"]
    pq_kems = [r for r in pq_results if r["subtype"] == "KEM"]
    
    # 1. Key Generation Time Comparison
    plot_bar_chart(
        [r["algorithm"] for r in results],
        [r["keygen_avg"] for r in results],
        [r["keygen_std"] for r in results],
        [r["type"] for r in results],
        "Key Generation Time (seconds)",
        f"key_gen_time_{timestamp}.png",
        "Key Generation Time Comparison"
    )
    
    # 2. Signature Size Comparison (where applicable)
    sig_algs = [r for r in results if r["signature_size"] is not None]
    if sig_algs:
        plot_bar_chart(
            [r["algorithm"] for r in sig_algs],
            [r["signature_size"] for r in sig_algs],
            None,
            [r["type"] for r in sig_algs],
            "Signature Size (bytes)",
            f"signature_size_{timestamp}.png",
            "Signature Size Comparison",
            log_scale=True
        )
    
    # 3. Key Size Comparison
    plot_bar_chart(
        [r["algorithm"] for r in results],
        [r["public_key_size"] for r in results],
        None,
        [r["type"] for r in results],
        "Public Key Size (bytes)",
        f"public_key_size_{timestamp}.png",
        "Public Key Size Comparison",
        log_scale=True
    )
    
    # 4. Sign/Verify Time Comparison (where applicable)
    sig_algs = [r for r in results if r["sign_avg"] is not None and r["verify_avg"] is not None]
    if sig_algs:
        # Signing time
        plot_bar_chart(
            [r["algorithm"] for r in sig_algs],
            [r["sign_avg"] for r in sig_algs],
            [r["sign_std"] for r in sig_algs],
            [r["type"] for r in sig_algs],
            "Signing Time (seconds)",
            f"signing_time_{timestamp}.png",
            "Signing Time Comparison"
        )
        
        # Verification time
        plot_bar_chart(
            [r["algorithm"] for r in sig_algs],
            [r["verify_avg"] for r in sig_algs],
            [r["verify_std"] for r in sig_algs],
            [r["type"] for r in sig_algs],
            "Verification Time (seconds)",
            f"verification_time_{timestamp}.png",
            "Verification Time Comparison"
        )
    
    # 5. Encrypt/Decrypt Time Comparison (where applicable)
    enc_algs = [r for r in results if r["encrypt_avg"] is not None]
    if enc_algs:
        # Encryption time
        plot_bar_chart(
            [r["algorithm"] for r in enc_algs],
            [r["encrypt_avg"] for r in enc_algs],
            [r["encrypt_std"] for r in enc_algs],
            [r["type"] for r in enc_algs],
            "Encryption/Encapsulation Time (seconds)",
            f"encryption_time_{timestamp}.png",
            "Encryption Time Comparison"
        )
        
        # Decryption time (for algorithms that have it)
        dec_algs = [r for r in enc_algs if r["decrypt_avg"] is not None]
        if dec_algs:
            plot_bar_chart(
                [r["algorithm"] for r in dec_algs],
                [r["decrypt_avg"] for r in dec_algs],
                [r["decrypt_std"] for r in dec_algs],
                [r["type"] for r in dec_algs],
                "Decryption/Decapsulation Time (seconds)",
                f"decryption_time_{timestamp}.png",
                "Decryption Time Comparison"
            )

def plot_bar_chart(labels, values, errors, categories, ylabel, filename, title, log_scale=False):
    plt.figure(figsize=(12, 6))
    
    # Get unique categories and assign colors
    unique_categories = list(set(categories))
    colors = plt.cm.tab10(np.linspace(0, 1, len(unique_categories)))
    category_colors = {cat: colors[i] for i, cat in enumerate(unique_categories)}
    
    # Create bars
    bar_width = 0.8
    x = np.arange(len(labels))
    
    # Plot bars with colors based on category
    bars = plt.bar(x, values, bar_width, 
                   yerr=errors, 
                   capsize=5,
                   color=[category_colors[cat] for cat in categories],
                   alpha=0.8)
    
    # Create legend
    legend_handles = [plt.Rectangle((0,0),1,1, color=category_colors[cat]) for cat in unique_categories]
    plt.legend(legend_handles, unique_categories)
    
    # Labels and title
    plt.xlabel('Algorithm')
    plt.ylabel(ylabel)
    plt.title(title)
    plt.xticks(x, labels, rotation=45, ha='right')
    plt.tight_layout()
    
    # Use log scale if requested
    if log_scale:
        plt.yscale('log')
    
    # Save the chart
    plt.savefig(os.path.join(OUTPUT_DIR, filename))
    plt.close()
    print(f"Chart saved as {os.path.join(OUTPUT_DIR, filename)}")

def run_benchmarks():
    print(f"Starting Cryptographic Algorithm Benchmarks")
    print(f"Number of runs per algorithm: {NUM_RUNS}")
    print(f"System information: {platform.system()} {platform.release()} ({platform.machine()})")
    
    # Classical algorithms
    if HAS_CRYPTOGRAPHY:
        print("\n=== Classical Cryptography Benchmarks ===")
        
        # RSA for KEM
        print("\n--- Key Encapsulation Mechanisms (KEM) ---")
        try:
            benchmark_rsa_kem(key_size=2048)
            benchmark_rsa_kem(key_size=3072)
            benchmark_rsa_kem(key_size=4096)
        except Exception as e:
            print(f"Error benchmarking RSA-KEM: {e}")
        
        # ECDH
        try:
            benchmark_ecdh(curve=ec.SECP256R1())  # P-256
            benchmark_ecdh(curve=ec.SECP384R1())  # P-384
        except Exception as e:
            print(f"Error benchmarking ECDH: {e}")
        
        # Signature algorithms
        print("\n--- Digital Signature Algorithms ---")
        # RSA-PSS
        try:
            benchmark_rsa_pss(key_size=2048)
            benchmark_rsa_pss(key_size=3072)
            benchmark_rsa_pss(key_size=4096)
        except Exception as e:
            print(f"Error benchmarking RSA-PSS: {e}")
        
        # Ed25519
        try:
            benchmark_ed25519()
        except Exception as e:
            print(f"Error benchmarking Ed25519: {e}")
    
    # Post-quantum algorithms
    if HAS_OQS:
        print("\n=== Post-Quantum Cryptography Benchmarks ===")
        
        # KEMs
        print("\n--- Key Encapsulation Mechanisms (KEM) ---")
        kem_algs = ["Kyber512", "Kyber768", "Kyber1024"]
        for alg in kem_algs:
            try:
                benchmark_pq_kem(alg)
            except Exception as e:
                print(f"Error benchmarking {alg}: {e}")
        
        # Signatures
        print("\n--- Digital Signature Algorithms ---")
        sig_algs = [
            "Dilithium2", 
            "Dilithium3", 
            "Dilithium5",
            "Falcon-512", 
            "Falcon-1024",
            "SPHINCS+-SHA2-128f-simple",
            "SPHINCS+-SHA2-256f-simple",
            "SPHINCS+-SHAKE-128f-simple"
        ]
        for alg in sig_algs:
            try:
                benchmark_pq_sig(alg)
            except Exception as e:
                print(f"Error benchmarking {alg}: {e}")
    
    # Export results
    if results:
        export_results()
    else:
        print("\nNo benchmarks completed successfully.")
        
def run_validation_tests():
    """
    Run validation tests on liboqs algorithms to ensure they function correctly
    """
    if not HAS_OQS:
        print("Skipping validation tests (liboqs not available)")
        return
        
    print("\n=== Validation Tests for liboqs Algorithms ===")
    
    # Test KEMs
    print("\nTesting Key Encapsulation Mechanisms (KEM):")
    kem_algs = ["Kyber512", "Kyber768", "Kyber1024"]
    
    for alg in kem_algs:
        try:
            success = True
            
            # Test multiple times to ensure reliability
            for i in range(3):
                # Initialize KEM
                client = KeyEncapsulation(alg)
                server = KeyEncapsulation(alg)
                
                # Generate keypair
                public_key = client.generate_keypair()
                secret_key = client.export_secret_key()
                
                # Encapsulation
                ciphertext, shared_secret_server = server.encap_secret(public_key)
                
                # Decapsulation
                shared_secret_client = client.decap_secret(ciphertext)
                
                # Verify shared secrets match
                if shared_secret_client != shared_secret_server:
                    print(f"  ❌ {alg}: Shared secrets don't match in run {i+1}")
                    success = False
                    break
            
            if success:
                print(f"  ✅ {alg}: Passed KEM test (3/3 successful encapsulations)")
                
        except Exception as e:
            print(f"  ❌ {alg}: Error during test: {e}")
    
    # Test signatures
    print("\nTesting Digital Signature Algorithms:")
    sig_algs = [
        "Dilithium2", 
        "Dilithium3", 
        "Dilithium5",
        "Falcon-512", 
        "Falcon-1024",
        "SPHINCS+-SHA2-128f-simple",
        "SPHINCS+-SHA2-256f-simple",
        "SPHINCS+-SHAKE-128f-simple"
    ]
    
    for alg in sig_algs:
        try:
            success = True
            
            # Test multiple times to ensure reliability
            for i in range(3):
                # Initialize signature scheme
                signer = Signature(alg)
                
                # Generate keypair
                public_key = signer.generate_keypair()
                secret_key = signer.export_secret_key()
                
                # Sign the message
                signature = signer.sign(MESSAGE)
                
                # Verify the signature
                is_valid = signer.verify(MESSAGE, signature, public_key)
                if not is_valid:
                    print(f"  ❌ {alg}: First signature verification failed in run {i+1}")
                    success = False
                    break
                
                # Sign the message again
                signature2 = signer.sign(MESSAGE)
                
                # Verify the second signature
                is_valid = signer.verify(MESSAGE, signature2, public_key)
                if not is_valid:
                    print(f"  ❌ {alg}: Second signature verification failed in run {i+1}")
                    success = False
                    break
                
                # Test with tampered message
                tampered_message = bytearray(MESSAGE)
                tampered_message[0] ^= 1  # Flip a bit
                is_valid = signer.verify(bytes(tampered_message), signature, public_key)
                if is_valid:
                    print(f"  ❌ {alg}: Verification incorrectly succeeded with tampered message in run {i+1}")
                    success = False
                    break
            
            if success:
                print(f"  ✅ {alg}: Passed signature test (3/3 successful sign/verify cycles)")
                
        except Exception as e:
            print(f"  ❌ {alg}: Error during test: {e}")


if __name__ == "__main__":
    run_validation_tests()


    run_benchmarks()


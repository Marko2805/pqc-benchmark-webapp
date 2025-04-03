import timeit
import statistics
import csv
import os
import platform
import matplotlib.pyplot as plt
import numpy as np
from datetime import datetime

from quantcrypt.internal.pqa.kem_algos import MLKEM_512, MLKEM_768, MLKEM_1024
from quantcrypt.internal.pqa.dss_algos import (
    MLDSA_44,  
    MLDSA_65,  
    MLDSA_87,  
    FALCON_512,
    FALCON_1024,
    FAST_SPHINCS,
    SMALL_SPHINCS
)

# Constants
NUM_RUNS = 5  # Number of runs for each algorithm
MESSAGE = b"Alice and Bob walk into a cryptography conference. Alice whispers to Bob, \"I just developed an unbreakable encryption scheme!\"Bob replies, \"That's great! Who did you tell?\"Alice says, \"I only told Eve.\"Bob sighs and says, \"Well, now the whole world knows.\""
OUTPUT_DIR = ".\Python\\results"

# Create output directory if it doesn't exist
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Results storage
results = []

def benchmark_kyber512():
    algorithm_name = "Kyber512"
    print(f"\nBenchmarking KEM: {algorithm_name}")
    
    # Store times
    keygen_times = []
    encap_times = []
    decap_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        kem = MLKEM_512()
        public_key, secret_key = kem.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Encapsulation
        start = timeit.default_timer()
        cipher_text, shared_secret = kem.encaps(public_key)
        encap_time = timeit.default_timer() - start
        encap_times.append(encap_time)
        
        # Decapsulation
        start = timeit.default_timer()
        shared_secret_copy = kem.decaps(secret_key, cipher_text)
        decap_time = timeit.default_timer() - start
        decap_times.append(decap_time)
        
        # Verify correctness
        assert shared_secret_copy == shared_secret, f"{algorithm_name} decapsulation failed!"
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": len(cipher_text)
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Encapsulation:  {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Decapsulation:  {result['decrypt_avg']:.6f}s ± {result['decrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Ciphertext:     {len(cipher_text)} bytes")
    print(f"    Shared Secret:  {len(shared_secret)} bytes")
    
    return result

def benchmark_kyber768():
    algorithm_name = "Kyber768"
    print(f"\nBenchmarking KEM: {algorithm_name}")
    
    # Store times
    keygen_times = []
    encap_times = []
    decap_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        kem = MLKEM_768()
        public_key, secret_key = kem.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Encapsulation
        start = timeit.default_timer()
        cipher_text, shared_secret = kem.encaps(public_key)
        encap_time = timeit.default_timer() - start
        encap_times.append(encap_time)
        
        # Decapsulation
        start = timeit.default_timer()
        shared_secret_copy = kem.decaps(secret_key, cipher_text)
        decap_time = timeit.default_timer() - start
        decap_times.append(decap_time)
        
        # Verify correctness
        assert shared_secret_copy == shared_secret, f"{algorithm_name} decapsulation failed!"
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": len(cipher_text)
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Encapsulation:  {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Decapsulation:  {result['decrypt_avg']:.6f}s ± {result['decrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Ciphertext:     {len(cipher_text)} bytes")
    print(f"    Shared Secret:  {len(shared_secret)} bytes")
    
    return result

def benchmark_kyber1024():

    algorithm_name = "Kyber1024"
    print(f"\nBenchmarking KEM: {algorithm_name}")
    
    # Store times
    keygen_times = []
    encap_times = []
    decap_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        kem = MLKEM_1024()
        public_key, secret_key = kem.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Encapsulation
        start = timeit.default_timer()
        cipher_text, shared_secret = kem.encaps(public_key)
        encap_time = timeit.default_timer() - start
        encap_times.append(encap_time)
        
        # Decapsulation
        start = timeit.default_timer()
        shared_secret_copy = kem.decaps(secret_key, cipher_text)
        decap_time = timeit.default_timer() - start
        decap_times.append(decap_time)
        
        # Verify correctness
        assert shared_secret_copy == shared_secret, f"{algorithm_name} decapsulation failed!"
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": len(cipher_text)
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Encapsulation:  {result['encrypt_avg']:.6f}s ± {result['encrypt_std']:.6f}s")
    print(f"    Decapsulation:  {result['decrypt_avg']:.6f}s ± {result['decrypt_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Ciphertext:     {len(cipher_text)} bytes")
    print(f"    Shared Secret:  {len(shared_secret)} bytes")
    
    return result

def mldsa_44():
    algorithm_name = "MLDSA_44"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = MLDSA_44()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def mldsa_65():
    algorithm_name = "MLDSA_65"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = MLDSA_65()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def mldsa_87():
    algorithm_name = "MLDSA_87"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = MLDSA_87()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_falcon512():
    algorithm_name = "Falcon-512"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = FALCON_512()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_falcon1024():
    algorithm_name = "Falcon-1024"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = FALCON_1024()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_fast_sphincs():
    algorithm_name = "FAST SPHINCS"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = FAST_SPHINCS()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def benchmark_small_sphincs():
    algorithm_name = "SMALL SPHINCS"
    print(f"\nBenchmarking Signature: {algorithm_name}")
    
    # Store times
    keygen_times = []
    sign_times = []
    verify_times = []
    
    for i in range(NUM_RUNS):
        print(f"  Run {i+1}/{NUM_RUNS}...")
        
        # Key generation
        start = timeit.default_timer()
        dss = SMALL_SPHINCS()
        public_key, secret_key = dss.keygen()
        keygen_time = timeit.default_timer() - start
        keygen_times.append(keygen_time)
        
        # Signing
        start = timeit.default_timer()
        signature = dss.sign(secret_key, MESSAGE)
        sign_time = timeit.default_timer() - start
        sign_times.append(sign_time)
        
        # Verification
        start = timeit.default_timer()
        dss.verify(public_key, MESSAGE, signature)
        verify_time = timeit.default_timer() - start
        verify_times.append(verify_time)
    
    # Calculate statistics
    result = {
        "algorithm": algorithm_name,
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
        "ciphertext_size": None
    }
    
    results.append(result)
    
    print(f"  Results for {algorithm_name}:")
    print(f"    Key Generation: {result['keygen_avg']:.6f}s ± {result['keygen_std']:.6f}s")
    print(f"    Signing:        {result['sign_avg']:.6f}s ± {result['sign_std']:.6f}s")
    print(f"    Verification:   {result['verify_avg']:.6f}s ± {result['verify_std']:.6f}s")
    print(f"    Public Key:     {len(public_key)} bytes")
    print(f"    Private Key:    {len(secret_key)} bytes")
    print(f"    Signature:      {len(signature)} bytes")
    
    return result

def run_benchmarks():
    # Clear previous results
    global results
    results = []
    
    # Print benchmark header
    print(f"Number of runs per algorithm: {NUM_RUNS}")
    
    # Key Encapsulation Mechanisms
    print("\n=== Key Encapsulation Mechanisms (KEM) ===")
    try:
        benchmark_kyber512()
    except Exception as e:
        print(f"Error benchmarking Kyber512: {e}")
    
    try:
        benchmark_kyber768()
    except Exception as e:
        print(f"Error benchmarking Kyber768: {e}")
    
    try:
        benchmark_kyber1024()
    except Exception as e:
        print(f"Error benchmarking Kyber1024: {e}")
    
    # Digital Signature Schemes
    print("\n=== Digital Signature Schemes ===")
    try:
        mldsa_44()
    except Exception as e:
        print(f"Error benchmarking MLDSA_44: {e}")
    
    try:
        mldsa_65()
    except Exception as e:
        print(f"Error benchmarking MLDSA_65: {e}")
    
    try:
        mldsa_87()
    except Exception as e:
        print(f"Error benchmarking MLDSA_87: {e}")
    
    try:
        benchmark_falcon512()
    except Exception as e:
        print(f"Error benchmarking Falcon-512: {e}")
    
    try:
        benchmark_falcon1024()
    except Exception as e:
        print(f"Error benchmarking Falcon-1024: {e}")
    
    try:
        benchmark_fast_sphincs()
    except Exception as e:
        print(f"Error benchmarking FAST SPHINCS: {e}")
    
    try:
        benchmark_small_sphincs()
    except Exception as e:
        print(f"Error benchmarking SMALL SPHINCS: {e}")
    
    # Export results if any benchmarks were successful
    if results:
        export_results()
    else:
        print("\nNo benchmarks completed successfully.")

def export_results():
    # Create timestamped filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(OUTPUT_DIR, f"quantcrypt_comparison_{timestamp}.csv")
    
    # Define CSV fieldnames
    fieldnames = [
        "algorithm", "type", "subtype", 
        "keygen_avg", "keygen_std", 
        "sign_avg", "sign_std", 
        "verify_avg", "verify_std",
        "encrypt_avg", "encrypt_std", 
        "decrypt_avg", "decrypt_std",
        "public_key_size", "private_key_size", 
        "signature_size", "ciphertext_size"
    ]
    
    # Write results to CSV
    try:
        with open(filename, 'w', newline='') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for result in results:
                writer.writerow(result)
        
        print(f"\nResults exported to {filename}")
        
        # Generate visualization charts
        generate_charts(timestamp) # Comment/remove this line to skip the chart generation
    
    except IOError as e:
        print(f"Error exporting results: {e}")

def generate_charts(timestamp):
    # Visualization generation configurations
    chart_configs = []
    
    # 1. Key Generation Time Comparison
    chart_configs.append({
        "title": "Post-Quantum Key Generation Time Comparison",
        "filename": f"pqc_key_gen_time_{timestamp}.png",
        "labels": [r["algorithm"] for r in results],
        "values": [r["keygen_avg"] for r in results],
        "errors": [r["keygen_std"] for r in results],
        "categories": [r["subtype"] for r in results],
        "ylabel": "Key Generation Time (seconds)"
    })
    
    # 2. Public Key Size Comparison
    chart_configs.append({
        "title": "Post-Quantum Public Key Size Comparison",
        "filename": f"pqc_public_key_size_{timestamp}.png",
        "labels": [r["algorithm"] for r in results],
        "values": [r["public_key_size"] for r in results],
        "errors": None,
        "categories": [r["subtype"] for r in results],
        "ylabel": "Public Key Size (bytes)",
        "log_scale": True
    })
    
    # 3. Signature Size Comparison (for Signature algorithms)
    sig_algs = [r for r in results if r["signature_size"] is not None]
    if sig_algs:
        chart_configs.append({
            "title": "Post-Quantum Signature Size Comparison",
            "filename": f"pqc_signature_size_{timestamp}.png",
            "labels": [r["algorithm"] for r in sig_algs],
            "values": [r["signature_size"] for r in sig_algs],
            "errors": None,
            "categories": ["Signature"] * len(sig_algs),
            "ylabel": "Signature Size (bytes)",
            "log_scale": True
        })
    
    # 4. Signing Time Comparison
    sig_time_algs = [r for r in results if r["sign_avg"] is not None]
    if sig_time_algs:
        chart_configs.append({
            "title": "Post-Quantum Signing Time Comparison",
            "filename": f"pqc_signing_time_{timestamp}.png",
            "labels": [r["algorithm"] for r in sig_time_algs],
            "values": [r["sign_avg"] for r in sig_time_algs],
            "errors": [r["sign_std"] for r in sig_time_algs],
            "categories": ["Signature"] * len(sig_time_algs),
            "ylabel": "Signing Time (seconds)"
        })
    
    # 5. Verification Time Comparison
    ver_time_algs = [r for r in results if r["verify_avg"] is not None]
    if ver_time_algs:
        chart_configs.append({
            "title": "Post-Quantum Verification Time Comparison",
            "filename": f"pqc_verification_time_{timestamp}.png",
            "labels": [r["algorithm"] for r in ver_time_algs],
            "values": [r["verify_avg"] for r in ver_time_algs],
            "errors": [r["verify_std"] for r in ver_time_algs],
            "categories": ["Signature"] * len(ver_time_algs),
            "ylabel": "Verification Time (seconds)"
        })
    
    # 6. KEM Encapsulation Time Comparison
    kem_encap_algs = [r for r in results if r["encrypt_avg"] is not None]
    if kem_encap_algs:
        chart_configs.append({
            "title": "Post-Quantum Encapsulation Time Comparison",
            "filename": f"pqc_encapsulation_time_{timestamp}.png",
            "labels": [r["algorithm"] for r in kem_encap_algs],
            "values": [r["encrypt_avg"] for r in kem_encap_algs],
            "errors": [r["encrypt_std"] for r in kem_encap_algs],
            "categories": ["KEM"] * len(kem_encap_algs),
            "ylabel": "Encapsulation Time (seconds)"
        })
    
    # 7. KEM Decapsulation Time Comparison
    kem_decap_algs = [r for r in results if r["decrypt_avg"] is not None]
    if kem_decap_algs:
        chart_configs.append({
            "title": "Post-Quantum Decapsulation Time Comparison",
            "filename": f"pqc_decapsulation_time_{timestamp}.png",
            "labels": [r["algorithm"] for r in kem_decap_algs],
            "values": [r["decrypt_avg"] for r in kem_decap_algs],
            "errors": [r["decrypt_std"] for r in kem_decap_algs],
            "categories": ["KEM"] * len(kem_decap_algs),
            "ylabel": "Decapsulation Time (seconds)"
        })
    
    # 8. Ciphertext Size Comparison (for KEMs)
    kem_ciphertext_algs = [r for r in results if r["ciphertext_size"] is not None]
    if kem_ciphertext_algs:
        chart_configs.append({
            "title": "Post-Quantum Ciphertext Size Comparison",
            "filename": f"pqc_ciphertext_size_{timestamp}.png",
            "labels": [r["algorithm"] for r in kem_ciphertext_algs],
            "values": [r["ciphertext_size"] for r in kem_ciphertext_algs],
            "errors": None,
            "categories": ["KEM"] * len(kem_ciphertext_algs),
            "ylabel": "Ciphertext Size (bytes)",
            "log_scale": True
        })
    
    # Generate all configured charts
    for config in chart_configs:
        plot_bar_chart(
            labels=config["labels"],
            values=config["values"],
            errors=config["errors"],
            categories=config["categories"],
            ylabel=config["ylabel"],
            filename=config["filename"],
            title=config["title"],
            log_scale=config.get("log_scale", False)
        )

def plot_bar_chart(labels, values, errors, categories, ylabel, filename, title, log_scale=False):
    # Create a new figure with increased resolution and size
    plt.figure(figsize=(16, 8), dpi=300)
    
    # Get unique categories and assign colors
    unique_categories = list(set(categories))
    
    color_palette = [
        '#0072B2',  # Blue
        '#E69F00',  # Orange
        '#009E73',  # Green
        '#CC79A7',  # Pink
        '#D55E00',  # Vermilion
        '#56B4E9',  # Sky Blue
        '#F0E442'   # Yellow
    ]
    
    # Ensure enough colors for unique categories
    if len(unique_categories) > len(color_palette):
        # Use more colors from matplotlib if needed
        color_palette.extend(plt.cm.Set3.colors)
    
    # Map categories to colors
    category_colors = {cat: color_palette[i % len(color_palette)] for i, cat in enumerate(unique_categories)}
    
    # Prepare bar positions and width
    bar_width = 0.8
    x = np.arange(len(labels))
    
    # Prepare error bars (convert None to NaN)
    if errors is not None:
        errors = [0 if e is None else e for e in errors]
    else:
        errors = [0] * len(labels)
    
    # Plot bars with colors based on category
    bars = plt.bar(x, values, bar_width, 
                   yerr=errors, 
                   capsize=5,
                   color=[category_colors[cat] for cat in categories],
                   alpha=0.8,
                   edgecolor='black',
                   linewidth=1)
    
    # Create legend
    legend_handles = [plt.Rectangle((0,0),1,1, color=category_colors[cat], alpha=0.8) for cat in unique_categories]
    plt.legend(legend_handles, unique_categories, loc='best')
    
    # Detailed formatting
    plt.xlabel('Algorithms', fontsize=12, fontweight='bold')
    plt.ylabel(ylabel, fontsize=12, fontweight='bold')
    plt.title(title, fontsize=14, fontweight='bold')
    
    # Rotate and align the tick labels
    plt.xticks(x, labels, rotation=45, ha='right', fontsize=10)
    plt.yticks(fontsize=10)
    
    # Add grid for readability
    plt.grid(axis='y', linestyle='--', alpha=0.7)
    
    # Use log scale if requested
    if log_scale:
        plt.yscale('log')
    
    # Adjust layout to prevent cutting off labels
    plt.tight_layout()
    
    # Save the chart
    full_path = os.path.join(OUTPUT_DIR, filename)
    plt.savefig(full_path, bbox_inches='tight')
    plt.close()
    
    print(f"Chart saved as {full_path}")

if __name__ == "__main__":
    run_benchmarks()
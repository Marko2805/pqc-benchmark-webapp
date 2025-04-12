# validation_tests.py
import sys
import time
import oqs

try:
    from oqs import KeyEncapsulation, Signature
    HAS_OQS = True
except ImportError:
    print("Erreur: liboqs-python n'est pas disponible. Veuillez l'installer avec:")
    print("pip install liboqs")
    HAS_OQS = False

# Message d'exemple pour les tests de signature
MESSAGE = b"Alice and Bob walk into a cryptography conference."

def run_validation_tests():
    """
    Run validation tests on liboqs algorithms to ensure they function correctly
    """
    if not HAS_OQS:
        print("Skipping validation tests (liboqs not available)")
        return False
        
    print("\n=== Validation Tests for liboqs Algorithms ===")
    
    all_tests_passed = True
    
    # Test KEMs
    print("\nTesting Key Encapsulation Mechanisms (KEM):")
    
    # Get all enabled KEM mechanisms
    print("  • Available KEM algorithms:")
    print(oqs.get_enabled_kem_mechanisms())
    print(oqs.get_enabled_sig_mechanisms()) 
    kem_algs = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    
    for alg in kem_algs:
        print(f"\nTesting {alg}:")
        try:
            success = True
            
            # Test 1: Vérification des attributs de l'algorithme
            with KeyEncapsulation(alg) as kem:
                print(f"  • Niveau NIST revendiqué: {kem.claimed_nist_level}")
                print(f"  • Taille de clé publique: {kem.length_public_key} octets")
                print(f"  • Taille de clé secrète: {kem.length_secret_key} octets")
                print(f"  • Taille de texte chiffré: {kem.length_ciphertext} octets")
                print(f"  • Taille de secret partagé: {kem.length_shared_secret} octets")
            
            # Test 2: Test de plusieurs cycles d'encapsulation/décapsulation
            for i in range(3):  # 3 cycles pour fiabilité
                # Client (décapsuleur)
                with KeyEncapsulation(alg) as client:
                    # Server (encapsuleur)
                    with KeyEncapsulation(alg) as server:
                        # Génération de paire de clés
                        public_key = client.generate_keypair()
                        
                        # Encapsulation
                        ciphertext, shared_secret_server = server.encap_secret(public_key)
                        
                        # Décapsulation
                        shared_secret_client = client.decap_secret(ciphertext)
                        
                        # Vérification que les secrets partagés correspondent
                        if shared_secret_client != shared_secret_server:
                            print(f"  ❌ Échec du cycle {i+1}: Les secrets partagés ne correspondent pas")
                            success = False
                            break
            
            # Test 3: Test avec un texte chiffré modifié
            with KeyEncapsulation(alg) as client:
                with KeyEncapsulation(alg) as server:
                    # Génération de paire de clés
                    public_key = client.generate_keypair()
                    
                    # Encapsulation
                    ciphertext, shared_secret_server = server.encap_secret(public_key)
                    
                    # Modification du texte chiffré
                    tampered_ciphertext = bytearray(ciphertext)
                    tampered_ciphertext[10] ^= 1  # Modification d'un bit
                    
                    # Décapsulation avec le texte chiffré modifié
                    try:
                        shared_secret_tampered = client.decap_secret(bytes(tampered_ciphertext))
                        
                        # Vérification que les secrets ne correspondent pas
                        if shared_secret_tampered == shared_secret_server:
                            print(f"  ❌ Échec: La décapsulation d'un texte chiffré modifié produit le même secret")
                            success = False
                        else:
                            print(f"  ✅ La décapsulation d'un texte chiffré modifié produit un secret différent (attendu)")
                    except Exception as e:
                        # Si la décapsulation échoue avec une erreur, c'est aussi acceptable
                        print(f"  ✅ La décapsulation a échoué avec un texte chiffré modifié (comportement acceptable)")
            
            # Résultat final pour cet algorithme
            if success:
                print(f"  ✅ {alg}: Tous les tests de validation ont réussi")
            else:
                print(f"  ❌ {alg}: Certains tests de validation ont échoué")
                all_tests_passed = False
                
        except Exception as e:
            print(f"  ❌ {alg}: Erreur pendant les tests: {e}")
            all_tests_passed = False
    
    # Test signatures
    print("\nTesting Digital Signature Algorithms:")

    
    # Get all enabled signature mechanisms
    sig_algs = [
        "ML-DSA-44", 
        "ML-DSA-65", 
        "ML-DSA-87",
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
            for i in range(3):  # Reduced to 3 cycles for faster execution
                # Initialize signature scheme
                with Signature(alg) as signer:
                    # Generate keypair
                    public_key = signer.generate_keypair()
                    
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
            else:
                all_tests_passed = False
                
        except Exception as e:
            print(f"  ❌ {alg}: Error during test: {e}")
            all_tests_passed = False
            
    return all_tests_passed

def run_long_term_tests(duration_secs=60):
    """
    Run long-term stability tests for all available algorithms.
    Default duration is 60 seconds per algorithm type (KEM and signature).
    """
    if not HAS_OQS:
        print("Skipping long-term tests (liboqs not available)")
        return False
    
    print(f"\n=== Long-term Stability Tests ({duration_secs} seconds per algorithm type) ===")
    
    all_tests_passed = True
    
    # KEM long-term tests
    print("\nRunning long-term KEM tests...")
    
    # Get all enabled KEM mechanisms
    
    kem_algs = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    
    # Adjust time per algorithm based on total count
    time_per_kem = duration_secs / len(kem_algs)
    
    for alg in kem_algs:
        print(f"\nLong-term test for KEM: {alg}")
        start_time = time.time()
        kem_count = 0
        kem_success = True
        
        try:
            while time.time() - start_time < time_per_kem:
                # Client (décapsuleur)
                with KeyEncapsulation(alg) as client:
                    # Server (encapsuleur)
                    with KeyEncapsulation(alg) as server:
                        # Génération de paire de clés
                        public_key = client.generate_keypair()
                        
                        # Encapsulation
                        ciphertext, shared_secret_server = server.encap_secret(public_key)
                        
                        # Décapsulation
                        shared_secret_client = client.decap_secret(ciphertext)
                        
                        # Vérification
                        if shared_secret_client != shared_secret_server:
                            print(f"  ❌ KEM verification failed after {kem_count} iterations")
                            kem_success = False
                            break
                        
                        kem_count += 1
                        if kem_count % 100 == 0:
                            elapsed = time.time() - start_time
                            print(f"  • {kem_count} KEM operations completed ({kem_count/elapsed:.2f} ops/sec)")
        except Exception as e:
            print(f"  ❌ KEM error during long-term test: {e}")
            kem_success = False
        
        if kem_success:
            print(f"  ✅ Completed {kem_count} KEM operations successfully for {alg}")
        else:
            all_tests_passed = False
    
    # Signature long-term tests
    print("\nRunning long-term signature tests...")
    oqs.get_enabled_kem_mechanisms()
    # Get all enabled signature mechanisms
    sig_algs = [
        "ML-DSA-44", 
        "ML-DSA-65", 
        "ML-DSA-87",
        "Falcon-512", 
        "Falcon-1024",
        "SPHINCS+-SHA2-128f-simple",
        "SPHINCS+-SHA2-256f-simple",
        "SPHINCS+-SHAKE-128f-simple"
    ]
    
    # Adjust time per algorithm based on total count
    time_per_sig = duration_secs / len(sig_algs)
    
    for alg in sig_algs:
        print(f"\nLong-term test for signature: {alg}")
        start_time = time.time()
        sig_count = 0
        sig_success = True
        
        try:
            with Signature(alg) as signer:
                public_key = signer.generate_keypair()
                
                while time.time() - start_time < time_per_sig:
                    signature = signer.sign(MESSAGE)
                    if not signer.verify(MESSAGE, signature, public_key):
                        print(f"  ❌ Signature verification failed after {sig_count} iterations")
                        sig_success = False
                        break
                    
                    sig_count += 1
                    if sig_count % 100 == 0:
                        elapsed = time.time() - start_time
                        print(f"  • {sig_count} signature operations completed ({sig_count/elapsed:.2f} ops/sec)")
        except Exception as e:
            print(f"  ❌ Signature error during long-term test: {e}")
            sig_success = False
        
        if sig_success:
            print(f"  ✅ Completed {sig_count} signature operations successfully for {alg}")
        else:
            all_tests_passed = False
    
    return all_tests_passed

if __name__ == "__main__":
    # Ce bloc s'exécute si le fichier est exécuté directement
    # mais pas s'il est importé comme module
    validation_success = run_validation_tests()
    long_test_success = run_long_term_tests(duration_secs=60)
    
    if validation_success and long_test_success:
        print("\n✅ Tous les tests ont réussi!")
        sys.exit(0)
    else:
        print("\n❌ Certains tests ont échoué.")
        sys.exit(1)
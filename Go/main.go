package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	// liboqs-go
	"github.com/open-quantum-safe/liboqs-go/oqs"

	// CIRCL pour ML-KEM et ML-DSA
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	// SPHINCS+ (kasperdi/SPHINCSPLUS-golang)
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
	"github.com/kasperdi/SPHINCSPLUS-golang/sphincs"
)

const (
	NUM_RUNS   = 1000 // Number of executions for each algorithm
	MESSAGE    = "Alice and Bob walk into a cryptography conference. Alice whispers to Bob, \"I just developed an unbreakable encryption scheme!\"Bob replies, \"That's great! Who did you tell?\"Alice says, \"I only told Eve.\"Bob sighs and says, \"Well, now the whole world knows.\""
	OUTPUT_DIR = "./Go/results" // Output directory for results
)

// Variables pour la disponibilité des bibliothèques
var (
	liboqsAvailable      bool
	circlAvailable       bool
	sphincsPlusAvailable bool
)

// Structure to store benchmark results
type BenchmarkResult struct {
	Algorithm          string
	Type               string  // "Classical" or "Post-Quantum"
	Subtype            string  // "KEM" or "Signature"
	KeyGenAvg          float64 // in seconds
	KeyGenStd          float64
	SignAvg            float64
	SignStd            float64
	VerifyAvg          float64
	VerifyStd          float64
	EncryptAvg         float64
	EncryptStd         float64
	DecryptAvg         float64
	DecryptStd         float64
	PublicKeySize      int
	PrivateKeySize     int
	SignatureSize      int
	CiphertextSize     int
	CiphertextOverhead int
}

// Global storage for results
var results []BenchmarkResult

// Benchmark for post-quantum KEM algorithms
func benchmarkPQKEM(kemName string) {
	fmt.Printf("\nBenchmarking KEM: %s\n", kemName)

	// Variables to store times and statistical calculations
	keygenTimes := make([]float64, NUM_RUNS)
	encapTimes := make([]float64, NUM_RUNS)
	decapTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, ciphertextSize, sharedSecretSize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Initialize the KEM
		client := oqs.KeyEncapsulation{}
		if err := client.Init(kemName, nil); err != nil {
			log.Fatalf("Error initializing KEM: %v", err)
		}
		defer client.Clean()

		server := oqs.KeyEncapsulation{}
		if err := server.Init(kemName, nil); err != nil {
			log.Fatalf("Error initializing KEM: %v", err)
		}
		defer server.Clean()

		// Key generation
		start := time.Now()
		publicKey, err := client.GenerateKeyPair()
		if err != nil {
			log.Fatalf("Error generating keypair: %v", err)
		}
		secretKey := client.ExportSecretKey()
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Encapsulation
		start = time.Now()
		ciphertext, sharedSecretServer, err := server.EncapSecret(publicKey)
		if err != nil {
			log.Fatalf("Error during encapsulation: %v", err)
		}
		encapTime := time.Since(start).Seconds()
		encapTimes[i] = encapTime

		// Decapsulation
		start = time.Now()
		sharedSecretClient, err := client.DecapSecret(ciphertext)
		if err != nil {
			log.Fatalf("Error during decapsulation: %v", err)
		}
		decapTime := time.Since(start).Seconds()
		decapTimes[i] = decapTime

		// Verification
		if !bytes.Equal(sharedSecretClient, sharedSecretServer) {
			log.Fatal("Shared secrets don't match!")
		}

		// Store sizes (only once is enough)
		if i == 0 {
			publicKeySize = len(publicKey)
			secretKeySize = len(secretKey)
			ciphertextSize = len(ciphertext)
			sharedSecretSize = len(sharedSecretServer)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	encapAvg := average(encapTimes)
	encapStd := stdDev(encapTimes)
	decapAvg := average(decapTimes)
	decapStd := stdDev(decapTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      kemName,
		Type:           "Post-Quantum (liboqs-go)",
		Subtype:        "KEM",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		EncryptAvg:     encapAvg,
		EncryptStd:     encapStd,
		DecryptAvg:     decapAvg,
		DecryptStd:     decapStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: secretKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", kemName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", encapAvg, encapStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", decapAvg, decapStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\n", sharedSecretSize)
}

// Benchmark for post-quantum signature algorithms
func benchmarkPQSig(sigName string) {
	fmt.Printf("\nBenchmarking Signature: %s\n", sigName)

	// Variables to store times and statistical calculations
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Initialize the signature
		signer := oqs.Signature{}
		if err := signer.Init(sigName, nil); err != nil {
			log.Fatalf("Error initializing signature: %v", err)
		}
		defer signer.Clean()

		verifier := oqs.Signature{}
		if err := verifier.Init(sigName, nil); err != nil {
			log.Fatalf("Error initializing signature: %v", err)
		}
		defer verifier.Clean()

		// Key generation
		start := time.Now()
		publicKey, err := signer.GenerateKeyPair()
		if err != nil {
			log.Fatalf("Error generating keypair: %v", err)
		}
		secretKey := signer.ExportSecretKey()
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Signature
		start = time.Now()
		signature, err := signer.Sign(msgBytes)
		if err != nil {
			log.Fatalf("Error signing message: %v", err)
		}
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Verification
		start = time.Now()
		isValid, err := verifier.Verify(msgBytes, signature, publicKey)
		if err != nil || !isValid {
			log.Fatalf("Error verifying signature: %v, valid: %v", err, isValid)
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Store sizes (only once is enough)
		if i == 0 {
			publicKeySize = len(publicKey)
			secretKeySize = len(secretKey)
			signatureSize = len(signature)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      sigName,
		Type:           "Post-Quantum (liboqs-go)",
		Subtype:        "Signature",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		SignAvg:        signAvg,
		SignStd:        signStd,
		VerifyAvg:      verifyAvg,
		VerifyStd:      verifyStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: secretKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", sigName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Export results to a CSV file
func exportResults() {
	// Create output directory if it doesn't exist
	if err := os.MkdirAll(OUTPUT_DIR, 0755); err != nil {
		log.Fatalf("Error creating output directory: %v", err)
	}

	// Generate filename with timestamp
	timestamp := time.Now().Format("20060102_150405")
	filename := filepath.Join(OUTPUT_DIR, fmt.Sprintf("crypto_comparison_%s.csv", timestamp))

	// Create CSV file
	file, err := os.Create(filename)
	if err != nil {
		log.Fatalf("Error creating CSV file: %v", err)
	}
	defer file.Close()

	// Prepare CSV writer
	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write header
	headers := []string{
		"algorithm", "type", "subtype",
		"keygen_avg", "keygen_std",
		"sign_avg", "sign_std",
		"verify_avg", "verify_std",
		"encrypt_avg", "encrypt_std",
		"decrypt_avg", "decrypt_std",
		"public_key_size", "private_key_size",
		"signature_size", "ciphertext_size", "ciphertext_overhead",
	}

	if err := writer.Write(headers); err != nil {
		log.Fatalf("Error writing CSV header: %v", err)
	}

	// Write data
	for _, r := range results {
		row := []string{
			r.Algorithm,
			r.Type,
			r.Subtype,
			fmt.Sprintf("%.6f", r.KeyGenAvg),
			fmt.Sprintf("%.6f", r.KeyGenStd),
			fmt.Sprintf("%.6f", r.SignAvg),
			fmt.Sprintf("%.6f", r.SignStd),
			fmt.Sprintf("%.6f", r.VerifyAvg),
			fmt.Sprintf("%.6f", r.VerifyStd),
			fmt.Sprintf("%.6f", r.EncryptAvg),
			fmt.Sprintf("%.6f", r.EncryptStd),
			fmt.Sprintf("%.6f", r.DecryptAvg),
			fmt.Sprintf("%.6f", r.DecryptStd),
			fmt.Sprintf("%d", r.PublicKeySize),
			fmt.Sprintf("%d", r.PrivateKeySize),
			fmt.Sprintf("%d", r.SignatureSize),
			fmt.Sprintf("%d", r.CiphertextSize),
			fmt.Sprintf("%d", r.CiphertextOverhead),
		}

		if err := writer.Write(row); err != nil {
			log.Fatalf("Error writing CSV row: %v", err)
		}
	}

	fmt.Printf("\nResults exported to %s\n", filename)
}

// Export results to separate CSV files by implementation type
func exportResultsByType() {
	// Create output directory if it doesn't exist
	if err := os.MkdirAll(OUTPUT_DIR, 0755); err != nil {
		log.Fatalf("Error creating output directory: %v", err)
	}

	// Group results by implementation type
	resultsByType := make(map[string][]BenchmarkResult)

	for _, result := range results {
		// Extract implementation type from the Type field
		implType := result.Type
		resultsByType[implType] = append(resultsByType[implType], result)
	}

	// Generate timestamp for all files
	timestamp := time.Now().Format("20060102_150405")

	// Export separate file for each implementation type
	for implType, typeResults := range resultsByType {
		// Create a safe filename from the implementation type
		safeType := implType
		for _, ch := range []string{" ", "(", ")", "/"} {
			safeType = strings.ReplaceAll(safeType, ch, "_")
		}

		filename := filepath.Join(OUTPUT_DIR, fmt.Sprintf("crypto_comparison_%s_%s.csv", safeType, timestamp))

		// Create CSV file
		file, err := os.Create(filename)
		if err != nil {
			log.Fatalf("Error creating CSV file for %s: %v", implType, err)
		}

		// Prepare CSV writer
		writer := csv.NewWriter(file)

		// Write header
		headers := []string{
			"algorithm", "type", "subtype",
			"keygen_avg", "keygen_std",
			"sign_avg", "sign_std",
			"verify_avg", "verify_std",
			"encrypt_avg", "encrypt_std",
			"decrypt_avg", "decrypt_std",
			"public_key_size", "private_key_size",
			"signature_size", "ciphertext_size", "ciphertext_overhead",
		}

		if err := writer.Write(headers); err != nil {
			log.Fatalf("Error writing CSV header: %v", err)
		}

		// Write data
		for _, r := range typeResults {
			row := []string{
				r.Algorithm,
				r.Type,
				r.Subtype,
				fmt.Sprintf("%.6f", r.KeyGenAvg),
				fmt.Sprintf("%.6f", r.KeyGenStd),
				fmt.Sprintf("%.6f", r.SignAvg),
				fmt.Sprintf("%.6f", r.SignStd),
				fmt.Sprintf("%.6f", r.VerifyAvg),
				fmt.Sprintf("%.6f", r.VerifyStd),
				fmt.Sprintf("%.6f", r.EncryptAvg),
				fmt.Sprintf("%.6f", r.EncryptStd),
				fmt.Sprintf("%.6f", r.DecryptAvg),
				fmt.Sprintf("%.6f", r.DecryptStd),
				fmt.Sprintf("%d", r.PublicKeySize),
				fmt.Sprintf("%d", r.PrivateKeySize),
				fmt.Sprintf("%d", r.SignatureSize),
				fmt.Sprintf("%d", r.CiphertextSize),
				fmt.Sprintf("%d", r.CiphertextOverhead),
			}

			if err := writer.Write(row); err != nil {
				log.Fatalf("Error writing CSV row: %v", err)
			}
		}

		writer.Flush()
		file.Close()
		fmt.Printf("\nResults for %s exported to %s\n", implType, filename)
	}
}

// Main function to run the benchmarks
func runBenchmarks() {
	fmt.Println("Starting Cryptographic Algorithm Benchmarks")
	fmt.Printf("Number of runs per algorithm: %d\n", NUM_RUNS)
	fmt.Printf("System information: %s %s (%s)\n", runtime.GOOS, runtime.GOARCH, runtime.Version())

	// Classical algorithms
	fmt.Println("\n=== Classical Cryptography Benchmarks ===")

	// RSA for KEM and signature
	fmt.Println("\n--- Classical Key Encapsulation Mechanisms (KEM) ---")
	// RSA KEM
	benchmarkRSAKEM(2048)
	benchmarkRSAKEM(3072)
	benchmarkRSAKEM(4096)

	// ECDH
	benchmarkECDH("P256")
	benchmarkECDH("P384")

	// Classical signatures
	fmt.Println("\n--- Classical Digital Signature Algorithms ---")
	// RSA-PSS
	benchmarkRSAPSS(2048)
	benchmarkRSAPSS(3072)
	benchmarkRSAPSS(4096)

	// Ed25519
	benchmarkEd25519()

	// Vérifier la disponibilité des bibliothèques PQ
	liboqsAvailable = checkLiboqsAvailability()
	circlAvailable = checkCIRCLAvailability()
	sphincsPlusAvailable = checkSPHINCSPlusAvailability()

	// Benchmarks liboqs-go
	if liboqsAvailable {
		fmt.Println("\n=== liboqs-go Post-Quantum Cryptography Benchmarks ===")

		// KEMs
		fmt.Println("\n--- Post-Quantum Key Encapsulation Mechanisms (KEM) ---")
		kemAlgs := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
		for _, alg := range kemAlgs {
			if oqs.IsKEMEnabled(alg) {
				benchmarkPQKEM(alg)
			} else {
				fmt.Printf("\nKEM algorithm %s is not enabled\n", alg)
			}
		}

		// Signatures
		fmt.Println("\n--- Post-Quantum Digital Signature Algorithms ---")
		sigAlgs := []string{
			"ML-DSA-44",
			"ML-DSA-65",
			"ML-DSA-87",
			"Falcon-512",
			"Falcon-1024",
			"SPHINCS+-SHA2-128f-simple",
			"SPHINCS+-SHA2-256f-simple",
			"SPHINCS+-SHAKE-128f-simple",
		}

		for _, alg := range sigAlgs {
			if oqs.IsSigEnabled(alg) {
				benchmarkPQSig(alg)
			} else {
				fmt.Printf("\nSignature algorithm %s is not enabled\n", alg)
			}
		}
	}

	// CIRCL benchmarks
	if circlAvailable {
		fmt.Println("\n=== CIRCL Post-Quantum Cryptography Benchmarks ===")

		// KEMs from CIRCL
		fmt.Println("\n--- CIRCL ML-KEM Key Encapsulation Mechanisms ---")
		kemVariants := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
		for _, variant := range kemVariants {
			benchmarkCIRCLKEM(variant)
		}

		// Signatures from CIRCL
		fmt.Println("\n--- CIRCL ML-DSA Digital Signature Algorithms ---")
		sigVariants := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
		for _, variant := range sigVariants {
			benchmarkCIRCLSig(variant)
		}
	}

	// SPHINCS+ (golang) benchmarks
	if sphincsPlusAvailable {
		fmt.Println("\n=== SPHINCS+ (golang) Benchmarks ===")
		sphincsVariants := []string{
			"SPHINCS+-SHA2-128f-simple",
			"SPHINCS+-SHA2-256f-simple",
			"SPHINCS+-SHAKE-128f-simple",
		}

		for _, variant := range sphincsVariants {
			benchmarkSPHINCSPlusSig(variant)
		}
	}

	// Export results
	if len(results) > 0 {
		exportResults()
		exportResultsByType() // Export separate CSVs by implementation type
	} else {
		fmt.Println("\nNo benchmarks completed successfully.")
	}
}

// Utility functions for statistical calculations
func average(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}

	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

func stdDev(values []float64) float64 {
	if len(values) <= 1 {
		return 0
	}

	avg := average(values)
	var sumSquares float64
	for _, v := range values {
		diff := v - avg
		sumSquares += diff * diff
	}
	variance := sumSquares / float64(len(values)-1)
	return float64(sqrt(variance))
}

func sqrt(x float64) float64 {
	z := x / 2.0
	for i := 0; i < 10; i++ {
		z -= (z*z - x) / (2 * z)
	}
	return z
}

// Benchmark RSA KEM (simulates KEM with RSA-OAEP)
func benchmarkRSAKEM(keySize int) {
	algorithmName := fmt.Sprintf("RSA-KEM-%d", keySize)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times
	keygenTimes := make([]float64, NUM_RUNS)
	encryptTimes := make([]float64, NUM_RUNS)
	decryptTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, ciphertextSize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			log.Fatalf("Error generating RSA key: %v", err)
		}
		publicKey := &privateKey.PublicKey
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Get key sizes
		privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			log.Fatalf("Error marshaling public key: %v", err)
		}

		// Generate a random session key (simulate KEM)
		sessionKey := make([]byte, 32) // 256-bit key
		_, err = rand.Read(sessionKey)
		if err != nil {
			log.Fatalf("Error generating random session key: %v", err)
		}

		// Encryption (encapsulation)
		start = time.Now()
		ciphertext, err := rsa.EncryptOAEP(
			sha256.New(),
			rand.Reader,
			publicKey,
			sessionKey,
			nil,
		)
		if err != nil {
			log.Fatalf("Error encrypting: %v", err)
		}
		encryptTime := time.Since(start).Seconds()
		encryptTimes[i] = encryptTime

		// Decryption (decapsulation)
		start = time.Now()
		decryptedKey, err := rsa.DecryptOAEP(
			sha256.New(),
			rand.Reader,
			privateKey,
			ciphertext,
			nil,
		)
		if err != nil {
			log.Fatalf("Error decrypting: %v", err)
		}
		decryptTime := time.Since(start).Seconds()
		decryptTimes[i] = decryptTime

		// Verify that the key is correctly recovered
		if !bytes.Equal(decryptedKey, sessionKey) {
			log.Fatal("RSA KEM decryption failed!")
		}

		// Get sizes (only once is enough)
		if i == 0 {
			privateKeySize = len(privateKeyBytes)
			publicKeySize = len(publicKeyBytes)
			ciphertextSize = len(ciphertext)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	encryptAvg := average(encryptTimes)
	encryptStd := stdDev(encryptTimes)
	decryptAvg := average(decryptTimes)
	decryptStd := stdDev(decryptTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:          algorithmName,
		Type:               "Classical",
		Subtype:            "KEM",
		KeyGenAvg:          keygenAvg,
		KeyGenStd:          keygenStd,
		EncryptAvg:         encryptAvg,
		EncryptStd:         encryptStd,
		DecryptAvg:         decryptAvg,
		DecryptStd:         decryptStd,
		PublicKeySize:      publicKeySize,
		PrivateKeySize:     privateKeySize,
		CiphertextSize:     ciphertextSize,
		CiphertextOverhead: ciphertextSize - 32, // Ciphertext size - session key size
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", encryptAvg, encryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", decryptAvg, decryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Printf("    Overhead:       %d bytes\n", ciphertextSize-32)
}

// Benchmark RSA PSS for digital signatures
func benchmarkRSAPSS(keySize int) {
	algorithmName := fmt.Sprintf("RSA-PSS-%d", keySize)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			log.Fatalf("Error generating RSA key: %v", err)
		}
		publicKey := &privateKey.PublicKey
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Get key sizes
		privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			log.Fatalf("Error marshaling public key: %v", err)
		}

		// Hash the message
		hash := sha256.Sum256(msgBytes)

		// Signature
		start = time.Now()
		signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], nil)
		if err != nil {
			log.Fatalf("Error signing: %v", err)
		}
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Verification
		start = time.Now()
		err = rsa.VerifyPSS(publicKey, crypto.SHA256, hash[:], signature, nil)
		if err != nil {
			log.Fatalf("Error verifying signature: %v", err)
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Get sizes (only once is enough)
		if i == 0 {
			privateKeySize = len(privateKeyBytes)
			publicKeySize = len(publicKeyBytes)
			signatureSize = len(signature)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "Signature",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		SignAvg:        signAvg,
		SignStd:        signStd,
		VerifyAvg:      verifyAvg,
		VerifyStd:      verifyStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Benchmark ECDH for key exchange
func benchmarkECDH(curveName string) {
	algorithmName := fmt.Sprintf("ECDH-%s", curveName)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables pour stocker les temps
	keygenTimes := make([]float64, NUM_RUNS)
	exchangeTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize int

	// Déterminer la courbe ECDH à utiliser
	var ecdhCurve ecdh.Curve
	switch curveName {
	case "P256":
		ecdhCurve = ecdh.P256()
	case "P384":
		ecdhCurve = ecdh.P384()
	case "P521":
		ecdhCurve = ecdh.P521()
	default:
		log.Fatalf("Courbe ECDH non supportée: %s", curveName)
	}

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Génération de clé pour Alice
		start := time.Now()
		privateKeyAlice, err := ecdhCurve.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("Erreur lors de la génération de clé EC pour Alice: %v", err)
		}
		publicKeyAlice := privateKeyAlice.PublicKey()
		keygenTimeAlice := time.Since(start).Seconds()

		// Génération de clé pour Bob
		start = time.Now()
		privateKeyBob, err := ecdhCurve.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("Erreur lors de la génération de clé EC pour Bob: %v", err)
		}
		publicKeyBob := privateKeyBob.PublicKey()
		keygenTimeBob := time.Since(start).Seconds()

		keygenTimes[i] = (keygenTimeAlice + keygenTimeBob) / 2 // Moyenne des deux

		// Échange de clé (Alice)
		start = time.Now()
		sharedSecretAlice, err := privateKeyAlice.ECDH(publicKeyBob)
		if err != nil {
			log.Fatalf("Erreur lors de l'échange ECDH par Alice: %v", err)
		}
		exchangeTimeAlice := time.Since(start).Seconds()

		// Échange de clé (Bob)
		start = time.Now()
		sharedSecretBob, err := privateKeyBob.ECDH(publicKeyAlice)
		if err != nil {
			log.Fatalf("Erreur lors de l'échange ECDH par Bob: %v", err)
		}
		exchangeTimeBob := time.Since(start).Seconds()

		exchangeTimes[i] = (exchangeTimeAlice + exchangeTimeBob) / 2 // Moyenne des deux

		// Vérifier que les secrets partagés sont identiques
		if !bytes.Equal(sharedSecretAlice, sharedSecretBob) {
			log.Fatal("Échec de l'échange de clés ECDH ! Les secrets partagés ne correspondent pas")
		}

		if i == 0 {
			// Pour la clé privée - utiliser Bytes() pour obtenir l'encodage de la clé
			privateKeyBytes := privateKeyAlice.Bytes()

			// Pour la clé publique - utiliser également Bytes()
			publicKeyBytes := publicKeyAlice.Bytes()

			privateKeySize = len(privateKeyBytes)
			publicKeySize = len(publicKeyBytes)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	exchangeAvg := average(exchangeTimes)
	exchangeStd := stdDev(exchangeTimes)

	// Stocker les résultats
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "KEM",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		EncryptAvg:     exchangeAvg, // Utiliser l'échange comme équivalent au chiffrement
		EncryptStd:     exchangeStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
	}

	results = append(results, result)

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Key Exchange:   %.6fs ± %.6fs\n", exchangeAvg, exchangeStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
}

// Benchmark Ed25519 for digital signatures
func benchmarkEd25519() {
	algorithmName := "Ed25519"
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatalf("Error generating Ed25519 key: %v", err)
		}
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Signature
		start = time.Now()
		signature := ed25519.Sign(privateKey, msgBytes)
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Verification
		start = time.Now()
		valid := ed25519.Verify(publicKey, msgBytes, signature)
		if !valid {
			log.Fatal("Ed25519 signature verification failed!")
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Get sizes (only once is enough)
		if i == 0 {
			privateKeySize = len(privateKey)
			publicKeySize = len(publicKey)
			signatureSize = len(signature)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "Signature",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		SignAvg:        signAvg,
		SignStd:        signStd,
		VerifyAvg:      verifyAvg,
		VerifyStd:      verifyStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Benchmark CIRCL ML-KEM
func benchmarkCIRCLKEM(kemVariant string) {
	var algorithmName string
	var scheme kem.Scheme

	// Map the variant names to CIRCL schemes
	switch kemVariant {
	case "ML-KEM-512":
		algorithmName = "CIRCL-ML-KEM-512"
		scheme = mlkem512.Scheme()
	case "ML-KEM-768":
		algorithmName = "CIRCL-ML-KEM-768"
		scheme = mlkem768.Scheme()
	case "ML-KEM-1024":
		algorithmName = "CIRCL-ML-KEM-1024"
		scheme = mlkem1024.Scheme()
	default:
		log.Fatalf("Unsupported ML-KEM variant: %s", kemVariant)
	}

	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times and statistical calculations
	keygenTimes := make([]float64, NUM_RUNS)
	encapTimes := make([]float64, NUM_RUNS)
	decapTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, ciphertextSize, sharedSecretSize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			log.Fatalf("Error generating keypair: %v", err)
		}
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Encapsulation
		start = time.Now()
		ciphertext, sharedSecret, err := scheme.Encapsulate(publicKey)
		if err != nil {
			log.Fatalf("Error during encapsulation: %v", err)
		}
		encapTime := time.Since(start).Seconds()
		encapTimes[i] = encapTime

		// Decapsulation
		start = time.Now()
		decapSharedSecret, err := scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			log.Fatalf("Error during decapsulation: %v", err)
		}
		decapTime := time.Since(start).Seconds()
		decapTimes[i] = decapTime

		// Verification
		if !bytes.Equal(sharedSecret, decapSharedSecret) {
			log.Fatal("Shared secrets don't match!")
		}

		// Store sizes (only once is enough)
		if i == 0 {
			pkBytes, _ := publicKey.MarshalBinary()
			skBytes, _ := privateKey.MarshalBinary()
			publicKeySize = len(pkBytes)
			secretKeySize = len(skBytes)
			ciphertextSize = len(ciphertext)
			sharedSecretSize = len(sharedSecret)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	encapAvg := average(encapTimes)
	encapStd := stdDev(encapTimes)
	decapAvg := average(decapTimes)
	decapStd := stdDev(decapTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum (CIRCL)",
		Subtype:        "KEM",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		EncryptAvg:     encapAvg,
		EncryptStd:     encapStd,
		DecryptAvg:     decapAvg,
		DecryptStd:     decapStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: secretKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", encapAvg, encapStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", decapAvg, decapStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\n", sharedSecretSize)
}

// Benchmark CIRCL ML-DSA
func benchmarkCIRCLSig(sigVariant string) {
	var algorithmName string
	var scheme sign.Scheme

	// Map the variant names to CIRCL schemes
	switch sigVariant {
	case "ML-DSA-44":
		algorithmName = "CIRCL-ML-DSA-44"
		scheme = mldsa44.Scheme()
	case "ML-DSA-65":
		algorithmName = "CIRCL-ML-DSA-65"
		scheme = mldsa65.Scheme()
	case "ML-DSA-87":
		algorithmName = "CIRCL-ML-DSA-87"
		scheme = mldsa87.Scheme()
	default:
		log.Fatalf("Unsupported ML-DSA variant: %s", sigVariant)
	}

	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times and statistical calculations
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey()
		if err != nil {
			log.Fatalf("Error generating key: %v", err)
		}
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Signature
		start = time.Now()
		signature := scheme.Sign(privateKey, msgBytes, nil)
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Verification
		start = time.Now()
		isValid := scheme.Verify(publicKey, msgBytes, signature, nil)
		if !isValid {
			log.Fatal("Signature verification failed!")
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Store sizes (only once is enough)
		if i == 0 {
			pkBytes, _ := publicKey.MarshalBinary()
			skBytes, _ := privateKey.MarshalBinary()
			publicKeySize = len(pkBytes)
			secretKeySize = len(skBytes)
			signatureSize = len(signature)
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum (CIRCL)",
		Subtype:        "Signature",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		SignAvg:        signAvg,
		SignStd:        signStd,
		VerifyAvg:      verifyAvg,
		VerifyStd:      verifyStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: secretKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Benchmark SPHINCS+
func benchmarkSPHINCSPlusSig(variant string) {
	// Map variant string to appropriate parameter set
	var params *parameters.Parameters
	var algorithmName string

	switch variant {
	case "SPHINCS+-SHA2-128f-simple":
		algorithmName = "SPHINCSPLUS-golang-SHA2-128f-simple"
		params = parameters.MakeSphincsPlusSHA256128fSimple(false)
	case "SPHINCS+-SHA2-256f-simple":
		algorithmName = "SPHINCSPLUS-golang-SHA2-256f-simple"
		params = parameters.MakeSphincsPlusSHA256256fSimple(false)
	case "SPHINCS+-SHAKE-128f-simple":
		algorithmName = "SPHINCSPLUS-golang-SHAKE-128f-simple"
		params = parameters.MakeSphincsPlusSHAKE256128fSimple(false)
	default:
		log.Fatalf("Unsupported SPHINCS+ variant: %s", variant)
	}

	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables to store times and statistical calculations
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Key generation
		start := time.Now()
		sk, pk := sphincs.Spx_keygen(params)
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Signature
		start = time.Now()
		signature := sphincs.Spx_sign(params, msgBytes, sk)
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Verification
		start = time.Now()
		isValid := sphincs.Spx_verify(params, msgBytes, signature, pk)
		if !isValid {
			log.Fatal("Signature verification failed!")
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Store sizes (only once is enough)
		if i == 0 {
			// Estimate key sizes based on components
			publicKeySize = len(pk.PKseed) + len(pk.PKroot)
			secretKeySize = len(sk.SKseed) + len(sk.SKprf) + len(sk.PKseed) + len(sk.PKroot)

			// For signature size, we need to estimate it based on the components
			sigSize := len(signature.R)
			sigSize += len(signature.SIG_FORS.GetSK(0)) * params.K
			authSize := len(signature.SIG_FORS.GetAUTH(0))
			sigSize += authSize * params.K

			for _, xmssSig := range signature.SIG_HT.XMSSSignatures {
				sigSize += len(xmssSig.GetWOTSSig())
				sigSize += len(xmssSig.GetXMSSAUTH())
			}

			signatureSize = sigSize
		}
	}

	// Calculate averages and standard deviations
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum (SPHINCSPLUS-golang)",
		Subtype:        "Signature",
		KeyGenAvg:      keygenAvg,
		KeyGenStd:      keygenStd,
		SignAvg:        signAvg,
		SignStd:        signStd,
		VerifyAvg:      verifyAvg,
		VerifyStd:      verifyStd,
		PublicKeySize:  publicKeySize,
		PrivateKeySize: secretKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	// Display results
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Fonction pour vérifier la disponibilité de liboqs
func checkLiboqsAvailability() bool {
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("liboqs library not available, skipping liboqs-go implementations")
			return
		}
	}()

	// Test simple qui échouerait si la bibliothèque n'est pas disponible
	version := oqs.LiboqsVersion()
	if version != "" {
		fmt.Printf("\nliboqs version: %s\n", version)
		return true
	}
	return false
}

// Fonction pour vérifier la disponibilité de CIRCL
func checkCIRCLAvailability() bool {
	var success bool = true
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("CIRCL library not available, skipping CIRCL implementations")
			success = false
		}
	}()

	// Test simple qui échouerait si la bibliothèque n'est pas disponible
	_ = mlkem768.PublicKeySize
	fmt.Println("CIRCL library is available")
	return success
}

// Fonction pour vérifier la disponibilité de SPHINCS+
func checkSPHINCSPlusAvailability() bool {
	success := true
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("SPHINCSPLUS-golang library not available, skipping SPHINCS+ implementation")
			success = false
		}
	}()

	// Test simple qui échouerait si la bibliothèque n'est pas disponible
	_ = parameters.MakeSphincsPlusSHA256128fSimple
	fmt.Println("SPHINCSPLUS-golang library is available")
	return success
}

func main() {
	fmt.Printf("Starting Cryptographic Benchmarks\n")
	runBenchmarks()
}

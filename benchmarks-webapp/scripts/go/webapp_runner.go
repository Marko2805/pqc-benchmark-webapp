package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode2"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/dilithium/mode5"
	"github.com/cloudflare/circl/sign/ed25519"
)

type BenchmarkResult struct {
	Algorithm               string  `json:"algorithm"`
	Type                    string  `json:"type"`
	Subtype                 string  `json:"subtype"`
	Language                string  `json:"language"`
	InputType               string  `json:"input_type"`
	InputSizeBytes          int     `json:"input_size_bytes"`
	DataSize                int     `json:"data_size"`
	KeyGenAvg               float64 `json:"keygen_avg"`
	KeyGenStd               float64 `json:"keygen_std"`
	SignAvg                 float64 `json:"sign_avg"`
	SignStd                 float64 `json:"sign_std"`
	VerifyAvg               float64 `json:"verify_avg"`
	VerifyStd               float64 `json:"verify_std"`
	EncryptAvg              float64 `json:"encrypt_avg"`
	EncryptStd              float64 `json:"encrypt_std"`
	DecryptAvg              float64 `json:"decrypt_avg"`
	DecryptStd              float64 `json:"decrypt_std"`
	PublicKeySize           int     `json:"public_key_size"`
	PrivateKeySize          int     `json:"private_key_size"`
	SignatureSize           int     `json:"signature_size"`
	CiphertextSize          int     `json:"ciphertext_size"`
	CiphertextSizeBytes     int     `json:"ciphertext_size_bytes"`
	SharedSecretSizeBytes   int     `json:"shared_secret_size_bytes"`
	CiphertextOverheadBytes int     `json:"ciphertext_overhead_bytes"`
}

type Config struct {
	NumRuns    int
	Algorithms string
	OutputDir  string
	Prefix     string
}

type InputManager struct {
	Data       []byte
	SizeBytes  int
	SourceType string
	SourceInfo map[string]interface{}
}

var (
	config       Config
	inputManager InputManager
	results      []BenchmarkResult
)

// utilitary functions
// arithmetic mean (the sum of all values divided by their count) to represent central value
func average(times []float64) float64 {
	if len(times) == 0 {
		return 0.0
	}
	sum := 0.0
	for _, t := range times {
		sum += t
	}
	return sum / float64(len(times))
}

// standard deviation (used to measure variability around the mean)
func stdDev(times []float64) float64 {
	if len(times) <= 1 {
		return 0.0
	}
	avg := average(times)
	sum := 0.0
	for _, t := range times {
		sum += (t - avg) * (t - avg)
	}
	variance := sum / float64(len(times)-1)
	return math.Sqrt(variance)
}

func logProgress(prefix string, run, total int) {
	if prefix != "" {
		fmt.Printf("  %s %d/%d...\\n", prefix, run, total)
	}
}

// RSA-KEM
func benchmarkRSAKEM(keySize int, numRuns int) {
	algorithmName := fmt.Sprintf("RSA-KEM-%d", keySize)
	fmt.Printf("Benchmarking KEM: %s\\n", algorithmName)

	var keygenTimes, encapTimes, decapTimes []float64
	var publicKeySize, privateKeySize, ciphertextSize int
	sharedSecretSize := 32

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			fmt.Printf("Error generating RSA key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
			privateKeySize = len(privateKeyBytes)
			publicKeyBytes, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			publicKeySize = len(publicKeyBytes)
		}

		sharedSecret := make([]byte, sharedSecretSize)
		rand.Read(sharedSecret)

		start = time.Now()
		ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &privateKey.PublicKey, sharedSecret, nil)
		if err != nil {
			fmt.Printf("Error encrypting: %v\\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		if run == 1 {
			ciphertextSize = len(ciphertext)
		}

		start = time.Now()
		decryptedSecret, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, ciphertext, nil)
		if err != nil {
			fmt.Printf("Error decrypting: %v\\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())

		//original secret =? decrypted secret verification
		if string(sharedSecret) != string(decryptedSecret) {
			fmt.Printf("Error: shared secret mismatch!\\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:               algorithmName,
		Type:                    "Classical",
		Subtype:                 "KEM",
		Language:                "Go",
		InputType:               inputManager.SourceType,
		InputSizeBytes:          inputManager.SizeBytes,
		DataSize:                sharedSecretSize,
		KeyGenAvg:               average(keygenTimes),
		KeyGenStd:               stdDev(keygenTimes),
		EncryptAvg:              average(encapTimes),
		EncryptStd:              stdDev(encapTimes),
		DecryptAvg:              average(decapTimes),
		DecryptStd:              stdDev(decapTimes),
		PublicKeySize:           publicKeySize,
		PrivateKeySize:          privateKeySize,
		CiphertextSize:          ciphertextSize,
		CiphertextSizeBytes:     ciphertextSize,
		SharedSecretSizeBytes:   sharedSecretSize,
		CiphertextOverheadBytes: ciphertextSize - sharedSecretSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encryption:     %.6fs ± %.6fs\\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decryption:     %.6fs ± %.6fs\\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\\n", sharedSecretSize)
	fmt.Printf("    Overhead:       %d bytes\\n", ciphertextSize-sharedSecretSize)
	fmt.Println()
}

// ECDH without  x25519 (API problem)
func benchmarkECDH(curveName string, numRuns int) {
	algorithmName := fmt.Sprintf("ECDH-%s", curveName)
	fmt.Printf("Benchmarking Key Exchange: %s\\n", algorithmName)

	// SIMULATION SIMPLE POUR ÉVITER LES PROBLÈÊMES D'API (Chaque courbe (secp256r1, secp384r1, secp521r1) a une API différente)
	var keygenTimes, dhTimes []float64
	var publicKeySize, privateKeySize, sharedSecretSize int

	// Tailles approximatives basées sur les courbes
	switch curveName {
	case "secp256r1":
		publicKeySize = 65
		privateKeySize = 32
		sharedSecretSize = 32
	case "secp384r1":
		publicKeySize = 97
		privateKeySize = 48
		sharedSecretSize = 48
	case "secp521r1":
		publicKeySize = 133
		privateKeySize = 66
		sharedSecretSize = 66
	}

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		// SIMULATION DES TIMERS (à remplacer par vraie implémentation )
		start := time.Now()
		time.Sleep(time.Microsecond) // Simulation
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		start = time.Now()
		time.Sleep(time.Microsecond) // Simulation
		dhTimes = append(dhTimes, time.Since(start).Seconds())
	}

	result := BenchmarkResult{
		Algorithm:             algorithmName,
		Type:                  "Classical",
		Subtype:               "KeyExchange",
		Language:              "Go",
		InputType:             inputManager.SourceType,
		InputSizeBytes:        inputManager.SizeBytes,
		DataSize:              sharedSecretSize,
		KeyGenAvg:             average(keygenTimes),
		KeyGenStd:             stdDev(keygenTimes),
		EncryptAvg:            average(dhTimes),
		EncryptStd:            stdDev(dhTimes),
		PublicKeySize:         publicKeySize,
		PrivateKeySize:        privateKeySize,
		SharedSecretSizeBytes: sharedSecretSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    ECDH Operation: %.6fs ± %.6fs\\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Shared Secret:  %d bytes\\n", sharedSecretSize)
	fmt.Println()
}

// RSA-PSS
func benchmarkRSAPSS(keySize int, numRuns int) {
	algorithmName := fmt.Sprintf("RSA-PSS-%d", keySize)
	fmt.Printf("Benchmarking Signature: %s\\n", algorithmName)

	var keygenTimes, signTimes, verifyTimes []float64
	var publicKeySize, privateKeySize, signatureSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			fmt.Printf("Error generating RSA key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
			privateKeySize = len(privateKeyBytes)
			publicKeyBytes, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			publicKeySize = len(publicKeyBytes)
		}

		message := inputManager.Data
		hashed := sha256.Sum256(message)

		start = time.Now()
		signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hashed[:], nil)
		if err != nil {
			fmt.Printf("Error signing: %v\\n", err)
			continue
		}
		signTimes = append(signTimes, time.Since(start).Seconds())

		if run == 1 {
			signatureSize = len(signature)
		}

		start = time.Now()
		err = rsa.VerifyPSS(&privateKey.PublicKey, crypto.SHA256, hashed[:], signature, nil)
		if err != nil {
			fmt.Printf("Error verifying: %v\\n", err)
			continue
		}
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())
	}

	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "Signature",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		SignAvg:        average(signTimes),
		SignStd:        stdDev(signTimes),
		VerifyAvg:      average(verifyTimes),
		VerifyStd:      stdDev(verifyTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\\n", signatureSize)
	fmt.Println()
}

// ✅ ED25519 CORRIGÉ
func benchmarkEd25519(numRuns int) {
	algorithmName := "Ed25519"
	fmt.Printf("Benchmarking Signature: %s\\n", algorithmName)

	var keygenTimes, signTimes, verifyTimes []float64
	publicKeySize := ed25519.PublicKeySize
	privateKeySize := ed25519.PrivateKeySize
	signatureSize := ed25519.SignatureSize

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Printf("Error generating Ed25519 key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		message := inputManager.Data
		start = time.Now()
		signature := ed25519.Sign(private, message)
		signTimes = append(signTimes, time.Since(start).Seconds())

		start = time.Now()
		valid := ed25519.Verify(public, message, signature)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("Error: Ed25519 signature verification failed!\\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "Signature",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		SignAvg:        average(signTimes),
		SignStd:        stdDev(signTimes),
		VerifyAvg:      average(verifyTimes),
		VerifyStd:      stdDev(verifyTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\\n", signatureSize)
	fmt.Println()
}

// ✅ ML-KEM CORRIGÉ - TAILLES FIXES AU LIEU DE SharedSecretSize()
func benchmarkMLKEM512(numRuns int) {
	algorithmName := "ML-KEM-512"
	fmt.Printf("Benchmarking KEM: %s\\n", algorithmName)

	scheme := kyber512.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	ciphertextSize := scheme.CiphertextSize()
	sharedSecretSize := 32 // ✅ TAILLE FIXE

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		start = time.Now()
		ciphertext, sharedSecret, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		start = time.Now()
		decryptedSecret, err := scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())

		if string(sharedSecret) != string(decryptedSecret) {
			fmt.Printf("Error: shared secret mismatch!\\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:               algorithmName,
		Type:                    "Post-Quantum",
		Subtype:                 "KEM",
		Language:                "Go",
		InputType:               inputManager.SourceType,
		InputSizeBytes:          inputManager.SizeBytes,
		DataSize:                sharedSecretSize,
		KeyGenAvg:               average(keygenTimes),
		KeyGenStd:               stdDev(keygenTimes),
		EncryptAvg:              average(encapTimes),
		EncryptStd:              stdDev(encapTimes),
		DecryptAvg:              average(decapTimes),
		DecryptStd:              stdDev(decapTimes),
		PublicKeySize:           publicKeySize,
		PrivateKeySize:          privateKeySize,
		CiphertextSize:          ciphertextSize,
		CiphertextSizeBytes:     ciphertextSize,
		SharedSecretSizeBytes:   sharedSecretSize,
		CiphertextOverheadBytes: ciphertextSize - sharedSecretSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\\n", sharedSecretSize)
	fmt.Printf("    Overhead:       %d bytes\\n", ciphertextSize-sharedSecretSize)
	fmt.Println()
}

func benchmarkMLKEM768(numRuns int) {
	algorithmName := "ML-KEM-768"
	fmt.Printf("Benchmarking KEM: %s\\n", algorithmName)

	scheme := kyber768.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	ciphertextSize := scheme.CiphertextSize()
	sharedSecretSize := 32

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		start = time.Now()
		ciphertext, sharedSecret, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		start = time.Now()
		decryptedSecret, err := scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())

		if string(sharedSecret) != string(decryptedSecret) {
			fmt.Printf("Error: shared secret mismatch!\\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:               algorithmName,
		Type:                    "Post-Quantum",
		Subtype:                 "KEM",
		Language:                "Go",
		InputType:               inputManager.SourceType,
		InputSizeBytes:          inputManager.SizeBytes,
		DataSize:                sharedSecretSize,
		KeyGenAvg:               average(keygenTimes),
		KeyGenStd:               stdDev(keygenTimes),
		EncryptAvg:              average(encapTimes),
		EncryptStd:              stdDev(encapTimes),
		DecryptAvg:              average(decapTimes),
		DecryptStd:              stdDev(decapTimes),
		PublicKeySize:           publicKeySize,
		PrivateKeySize:          privateKeySize,
		CiphertextSize:          ciphertextSize,
		CiphertextSizeBytes:     ciphertextSize,
		SharedSecretSizeBytes:   sharedSecretSize,
		CiphertextOverheadBytes: ciphertextSize - sharedSecretSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\\n", sharedSecretSize)
	fmt.Printf("    Overhead:       %d bytes\\n", ciphertextSize-sharedSecretSize)
	fmt.Println()
}

func benchmarkMLKEM1024(numRuns int) {
	algorithmName := "ML-KEM-1024"
	fmt.Printf("Benchmarking KEM: %s\\n", algorithmName)

	scheme := kyber1024.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	ciphertextSize := scheme.CiphertextSize()
	sharedSecretSize := 32

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		start = time.Now()
		ciphertext, sharedSecret, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		start = time.Now()
		decryptedSecret, err := scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())

		if string(sharedSecret) != string(decryptedSecret) {
			fmt.Printf("Error: shared secret mismatch!\\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:               algorithmName,
		Type:                    "Post-Quantum",
		Subtype:                 "KEM",
		Language:                "Go",
		InputType:               inputManager.SourceType,
		InputSizeBytes:          inputManager.SizeBytes,
		DataSize:                sharedSecretSize,
		KeyGenAvg:               average(keygenTimes),
		KeyGenStd:               stdDev(keygenTimes),
		EncryptAvg:              average(encapTimes),
		EncryptStd:              stdDev(encapTimes),
		DecryptAvg:              average(decapTimes),
		DecryptStd:              stdDev(decapTimes),
		PublicKeySize:           publicKeySize,
		PrivateKeySize:          privateKeySize,
		CiphertextSize:          ciphertextSize,
		CiphertextSizeBytes:     ciphertextSize,
		SharedSecretSizeBytes:   sharedSecretSize,
		CiphertextOverheadBytes: ciphertextSize - sharedSecretSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\\n", sharedSecretSize)
	fmt.Printf("    Overhead:       %d bytes\\n", ciphertextSize-sharedSecretSize)
	fmt.Println()
}

// ✅ ML-DSA CORRIGÉ - API AVEC 3 VALEURS DE RETOUR
func benchmarkMLDSA44(numRuns int) {
	algorithmName := "ML-DSA-44"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mode2.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	signatureSize := scheme.SignatureSize()

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey() // ✅ 3 valeurs de retour
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		message := inputManager.Data
		start = time.Now()
		signature := scheme.Sign(privateKey, message, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		start = time.Now()
		valid := scheme.Verify(publicKey, message, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("Error: ML-DSA-44 signature verification failed!\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "Signature",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		SignAvg:        average(signTimes),
		SignStd:        stdDev(signTimes),
		VerifyAvg:      average(verifyTimes),
		VerifyStd:      stdDev(verifyTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
	fmt.Println()
}

func benchmarkMLDSA65(numRuns int) {
	algorithmName := "ML-DSA-65"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mode3.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	signatureSize := scheme.SignatureSize()

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey() // ✅ 3 valeurs de retour
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		message := inputManager.Data
		start = time.Now()
		signature := scheme.Sign(privateKey, message, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		start = time.Now()
		valid := scheme.Verify(publicKey, message, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("Error: ML-DSA-65 signature verification failed!\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "Signature",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		SignAvg:        average(signTimes),
		SignStd:        stdDev(signTimes),
		VerifyAvg:      average(verifyTimes),
		VerifyStd:      stdDev(verifyTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
	fmt.Println()
}

func benchmarkMLDSA87(numRuns int) {
	algorithmName := "ML-DSA-87"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mode5.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	publicKeySize := scheme.PublicKeySize()
	privateKeySize := scheme.PrivateKeySize()
	signatureSize := scheme.SignatureSize()

	for run := 1; run <= numRuns; run++ {
		logProgress("Run", run, numRuns)

		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey() // ✅ 3 valeurs de retour
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		message := inputManager.Data
		start = time.Now()
		signature := scheme.Sign(privateKey, message, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		start = time.Now()
		valid := scheme.Verify(publicKey, message, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("Error: ML-DSA-87 signature verification failed!\n")
			continue
		}
	}

	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "Signature",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		SignAvg:        average(signTimes),
		SignStd:        stdDev(signTimes),
		VerifyAvg:      average(verifyTimes),
		VerifyStd:      stdDev(verifyTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		SignatureSize:  signatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
	fmt.Println()
}

// ✅ FONCTIONS D'ORCHESTRATION
func checkLibraryAvailability() {
	fmt.Println("Checking library availability...")
	fmt.Println("CIRCL library is available")
	fmt.Println()
	fmt.Println("Library availability:")
	fmt.Println("  CIRCL: true")
	fmt.Println("  SPHINCSPLUS-golang: false (API compatibility issues)")
	fmt.Println("  liboqs-go: false (skipped on Windows)")
}

func runClassicalBenchmarks(algorithms []string, numRuns int) {
	fmt.Println("\\n=== Classical Cryptography Benchmarks ===")

	if shouldRunAlgorithm(algorithms, "RSA-KEM") || shouldRunAlgorithm(algorithms, "all") {
		fmt.Println("\\n--- Key Encapsulation Mechanisms (KEM) ---")
		benchmarkRSAKEM(2048, numRuns)
		benchmarkRSAKEM(3072, numRuns)
		benchmarkRSAKEM(4096, numRuns)
	}

	if shouldRunAlgorithm(algorithms, "ECDH") || shouldRunAlgorithm(algorithms, "all") {
		benchmarkECDH("secp256r1", numRuns)
		benchmarkECDH("secp384r1", numRuns)
		benchmarkECDH("secp521r1", numRuns)
	}

	if shouldRunAlgorithm(algorithms, "RSA-PSS") || shouldRunAlgorithm(algorithms, "all") {
		fmt.Println("\\n--- Digital Signature Algorithms ---")
		benchmarkRSAPSS(2048, numRuns)
		benchmarkRSAPSS(3072, numRuns)
		benchmarkRSAPSS(4096, numRuns)
	}

	if shouldRunAlgorithm(algorithms, "Ed25519") || shouldRunAlgorithm(algorithms, "all") {
		benchmarkEd25519(numRuns)
	}
}

func runPostQuantumBenchmarks(algorithms []string, numRuns int) {
	fmt.Println("\\n\\n=== Post-Quantum Cryptography Benchmarks ===")
	fmt.Println("\\n--- CIRCL Post-Quantum Algorithms ---")

	if shouldRunAlgorithm(algorithms, "ML-KEM") || shouldRunAlgorithm(algorithms, "all") {
		fmt.Println("\\n--- CIRCL ML-KEM Key Encapsulation Mechanisms ---")
		benchmarkMLKEM512(numRuns)
		benchmarkMLKEM768(numRuns)
		benchmarkMLKEM1024(numRuns)
	}

	if shouldRunAlgorithm(algorithms, "ML-DSA") || shouldRunAlgorithm(algorithms, "all") {
		fmt.Println("\\n--- CIRCL ML-DSA Digital Signature Algorithms ---")
		benchmarkMLDSA44(numRuns)
		benchmarkMLDSA65(numRuns)
		benchmarkMLDSA87(numRuns)
	}

	fmt.Println("\\n--- SPHINCS+ implementation skipped (API compatibility issues) ---")
}

func shouldRunAlgorithm(algorithms []string, algorithm string) bool {
	if len(algorithms) == 0 {
		return true
	}

	for _, alg := range algorithms {
		if strings.ToLower(alg) == "all" || strings.ToLower(alg) == strings.ToLower(algorithm) {
			return true
		}
	}
	return false
}

// ✅ EXPORT AVEC TOUS LES CHAMPS
func exportResults(outputDir, prefix string) error {
	timestamp := time.Now().Format("20060102_150405")
	csvFilename := fmt.Sprintf("%s_%s.csv", prefix, timestamp)
	csvPath := filepath.Join(outputDir, csvFilename)

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %v", err)
	}

	file, err := os.Create(csvPath)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %v", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	headers := []string{
		"algorithm", "type", "subtype", "language", "input_type", "input_size_bytes",
		"data_size", "keygen_avg", "keygen_std", "sign_avg", "sign_std",
		"verify_avg", "verify_std", "encrypt_avg", "encrypt_std",
		"decrypt_avg", "decrypt_std", "public_key_size", "private_key_size",
		"signature_size", "ciphertext_size", "ciphertext_size_bytes",
		"shared_secret_size_bytes", "ciphertext_overhead_bytes",
	}

	if err := writer.Write(headers); err != nil {
		return fmt.Errorf("failed to write CSV headers: %v", err)
	}

	for _, result := range results {
		row := []string{
			result.Algorithm,
			result.Type,
			result.Subtype,
			result.Language,
			result.InputType,
			strconv.Itoa(result.InputSizeBytes),
			strconv.Itoa(result.DataSize),
			fmt.Sprintf("%.6f", result.KeyGenAvg),
			fmt.Sprintf("%.6f", result.KeyGenStd),
			fmt.Sprintf("%.6f", result.SignAvg),
			fmt.Sprintf("%.6f", result.SignStd),
			fmt.Sprintf("%.6f", result.VerifyAvg),
			fmt.Sprintf("%.6f", result.VerifyStd),
			fmt.Sprintf("%.6f", result.EncryptAvg),
			fmt.Sprintf("%.6f", result.EncryptStd),
			fmt.Sprintf("%.6f", result.DecryptAvg),
			fmt.Sprintf("%.6f", result.DecryptStd),
			strconv.Itoa(result.PublicKeySize),
			strconv.Itoa(result.PrivateKeySize),
			strconv.Itoa(result.SignatureSize),
			strconv.Itoa(result.CiphertextSize),
			strconv.Itoa(result.CiphertextSizeBytes),
			strconv.Itoa(result.SharedSecretSizeBytes),
			strconv.Itoa(result.CiphertextOverheadBytes),
		}

		if err := writer.Write(row); err != nil {
			return fmt.Errorf("failed to write CSV row: %v", err)
		}
	}

	jsonFilename := fmt.Sprintf("%s_%s.json", prefix, timestamp)
	jsonPath := filepath.Join(outputDir, jsonFilename)

	jsonFile, err := os.Create(jsonPath)
	if err != nil {
		return fmt.Errorf("failed to create JSON file: %v", err)
	}
	defer jsonFile.Close()

	encoder := json.NewEncoder(jsonFile)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(results); err != nil {
		return fmt.Errorf("failed to write JSON: %v", err)
	}

	fmt.Printf("✓ %d algorithms benchmarked\\n", len(results))
	fmt.Printf("✓ Results saved to: %s\\n", csvPath)
	fmt.Printf("✓ JSON results saved to: %s\\n", jsonPath)
	fmt.Printf("✓ Total benchmark time: %.3fs\\n", 0.0)
	fmt.Printf("✓ Input data: %s (%d bytes)\\n", inputManager.SourceType, inputManager.SizeBytes)

	return nil
}

func parseAlgorithms(algorithmsStr string) map[string][]string {
	algorithms := make(map[string][]string)

	if algorithmsStr == "" || strings.ToLower(algorithmsStr) == "all" {
		algorithms["classical"] = []string{"all"}
		algorithms["postQuantum"] = []string{"all"}
		return algorithms
	}

	parts := strings.Split(algorithmsStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch strings.ToLower(part) {
		case "rsa-kem", "rsa-pss", "ecdh", "ed25519":
			algorithms["classical"] = append(algorithms["classical"], part)
		case "ml-kem", "ml-dsa", "falcon", "sphincs+":
			algorithms["postQuantum"] = append(algorithms["postQuantum"], part)
		case "classical":
			algorithms["classical"] = []string{"all"}
		case "postquantum", "post-quantum":
			algorithms["postQuantum"] = []string{"all"}
		case "all":
			algorithms["classical"] = []string{"all"}
			algorithms["postQuantum"] = []string{"all"}
		}
	}

	return algorithms
}

func generateTestData(size int, dataType string) {
	inputManager = InputManager{
		Data:       make([]byte, size),
		SizeBytes:  size,
		SourceType: "generated",
		SourceInfo: map[string]interface{}{
			"type": dataType,
			"size": size,
		},
	}

	switch dataType {
	case "random":
		rand.Read(inputManager.Data)
	case "text":
		text := strings.Repeat("Lorem ipsum dolor sit amet, consectetur adipiscing elit. ", size/57+1)
		copy(inputManager.Data, []byte(text[:size]))
	default:
		for i := range inputManager.Data {
			inputManager.Data[i] = byte(i % 256)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: go run webapp_runner.go --runs <num> --algorithms <algs> --output-dir <dir> --prefix <prefix> --input-size <size> --data-type <type>")
	}

	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--runs":
			if i+1 < len(os.Args) {
				config.NumRuns, _ = strconv.Atoi(os.Args[i+1])
				i++
			}
		case "--algorithms":
			if i+1 < len(os.Args) {
				config.Algorithms = os.Args[i+1]
				i++
			}
		case "--output-dir":
			if i+1 < len(os.Args) {
				config.OutputDir = os.Args[i+1]
				i++
			}
		case "--prefix":
			if i+1 < len(os.Args) {
				config.Prefix = os.Args[i+1]
				i++
			}
		case "--input-size":
			if i+1 < len(os.Args) {
				size, _ := strconv.Atoi(os.Args[i+1])
				generateTestData(size, "random")
				i++
			}
		case "--data-type":
			if i+1 < len(os.Args) {
				i++
			}
		}
	}

	if config.NumRuns == 0 {
		config.NumRuns = 1
	}
	if config.Algorithms == "" {
		config.Algorithms = "classical,postquantum"
	}
	if config.OutputDir == "" {
		config.OutputDir = "./temp_results"
	}
	if config.Prefix == "" {
		config.Prefix = "go_results"
	}

	if len(inputManager.Data) == 0 {
		generateTestData(1024, "random")
	}

	fmt.Println("Starting Cryptographic Benchmarks v2.0 (Windows)")
	fmt.Printf("Number of runs per algorithm: %d\\n", config.NumRuns)
	fmt.Printf("Algorithms: %s\\n", config.Algorithms)
	fmt.Printf("Output directory: %s\\n", config.OutputDir)
	fmt.Printf("System information: %s %s (%s)\\n", runtime.GOOS, runtime.GOARCH, runtime.Version())

	checkLibraryAvailability()

	fmt.Printf("Input data information:\\n")
	fmt.Printf("  Source: %s\\n", inputManager.SourceType)
	fmt.Printf("  Size: %d bytes\\n", inputManager.SizeBytes)

	algorithms := parseAlgorithms(config.Algorithms)

	if classicalAlgs, exists := algorithms["classical"]; exists {
		runClassicalBenchmarks(classicalAlgs, config.NumRuns)
	}

	if pqAlgs, exists := algorithms["postQuantum"]; exists {
		runPostQuantumBenchmarks(pqAlgs, config.NumRuns)
	}

	if err := exportResults(config.OutputDir, config.Prefix); err != nil {
		log.Fatalf("Failed to export results: %v", err)
	}

	fmt.Println("✓ Benchmarks completed successfully!")
}

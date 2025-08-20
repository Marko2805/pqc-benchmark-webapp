package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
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

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type InputManager struct {
	Data       []byte
	SizeBytes  int
	SourceType string
	SourceInfo map[string]interface{}
}

type BenchmarkResult struct {
	Algorithm               string  `json:"algorithm"`
	Type                    string  `json:"type"`
	Subtype                 string  `json:"subtype"`
	Language                string  `json:"language"`
	InputType               string  `json:"input_type"`
	InputSizeBytes          int     `json:"input_size_bytes"`
	DataSize                int     `json:"data_size,omitempty"`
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

var (
	results      []BenchmarkResult
	inputManager InputManager
	config       struct {
		NumRuns    int
		Algorithms string
		OutputDir  string
		Prefix     string
	}
)

func logProgress(message string, current, total int) {
	if current > 0 && total > 0 {
		fmt.Printf("  Run %d/%d...\n", current, total)
	} else {
		fmt.Println(message)
	}
}

func average(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sum := 0.0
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
	sumSquares := 0.0
	for _, v := range values {
		diff := v - avg
		sumSquares += diff * diff
	}
	variance := sumSquares / float64(len(values)-1)
	return math.Sqrt(variance)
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
		// Fill with zeros as default
		for i := range inputManager.Data {
			inputManager.Data[i] = byte(i % 256)
		}
	}
}

// RSA-KEM implementation
func benchmarkRSAKEM(keySize int, numRuns int) {
	algorithmName := fmt.Sprintf("RSA-KEM-%d", keySize)
	fmt.Printf("Benchmarking KEM: %s\n", algorithmName)

	var keygenTimes, encryptTimes, decryptTimes []float64
	var publicKeySize, privateKeySize, ciphertextSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			fmt.Printf("Error generating RSA key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			// Fixed: x509.MarshalPKCS1PrivateKey only returns []byte, not ([]byte, error)
			privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
			privateKeySize = len(privateKeyBytes)
			publicKeyBytes, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			publicKeySize = len(publicKeyBytes)
		}

		// Simulate KEM: encrypt a random session key
		sessionKey := make([]byte, 32) // 256-bit session key
		rand.Read(sessionKey)

		// Encryption (simulate KEM encapsulation)
		start = time.Now()
		ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &privateKey.PublicKey, sessionKey, nil)
		if err != nil {
			fmt.Printf("Error encrypting: %v\n", err)
			continue
		}
		encryptTimes = append(encryptTimes, time.Since(start).Seconds())

		if run == 1 {
			ciphertextSize = len(ciphertext)
		}

		// Decryption (simulate KEM decapsulation)
		start = time.Now()
		_, err = rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, ciphertext, nil)
		if err != nil {
			fmt.Printf("Error decrypting: %v\n", err)
			continue
		}
		decryptTimes = append(decryptTimes, time.Since(start).Seconds())
	}

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Classical",
		Subtype:        "KEM",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		DataSize:       32, // Session key size
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		EncryptAvg:     average(encryptTimes),
		EncryptStd:     stdDev(encryptTimes),
		DecryptAvg:     average(decryptTimes),
		DecryptStd:     stdDev(decryptTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encryption:     %.6fs ± %.6fs\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decryption:     %.6fs ± %.6fs\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Println()
}

// ECDH implementation
func benchmarkECDH(curveName string, numRuns int) {
	algorithmName := fmt.Sprintf("ECDH-%s", curveName)
	fmt.Printf("Benchmarking KEM: %s\n", algorithmName)

	var curve ecdh.Curve
	switch curveName {
	case "secp256r1":
		curve = ecdh.P256()
	case "secp384r1":
		curve = ecdh.P384()
	case "secp521r1":
		curve = ecdh.P521()
	default:
		fmt.Printf("Unknown curve: %s\n", curveName)
		return
	}

	var keygenTimes, ecdhTimes []float64
	var publicKeySize, privateKeySize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation (Alice)
		start := time.Now()
		privateKeyA, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Printf("Error generating key A: %v\n", err)
			continue
		}

		// Key Generation (Bob)
		privateKeyB, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Printf("Error generating key B: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = len(privateKeyA.PublicKey().Bytes())
			privateKeySize = len(privateKeyA.Bytes())
		}

		// ECDH operation
		start = time.Now()
		_, err = privateKeyA.ECDH(privateKeyB.PublicKey())
		if err != nil {
			fmt.Printf("Error in ECDH: %v\n", err)
			continue
		}
		ecdhTimes = append(ecdhTimes, time.Since(start).Seconds())
	}

	// Store results
	result := BenchmarkResult{
		Algorithm:             algorithmName,
		Type:                  "Classical",
		Subtype:               "KEM",
		Language:              "Go",
		InputType:             inputManager.SourceType,
		InputSizeBytes:        inputManager.SizeBytes,
		KeyGenAvg:             average(keygenTimes),
		KeyGenStd:             stdDev(keygenTimes),
		EncryptAvg:            average(ecdhTimes),
		EncryptStd:            stdDev(ecdhTimes),
		PublicKeySize:         publicKeySize,
		PrivateKeySize:        privateKeySize,
		SharedSecretSizeBytes: privateKeySize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    ECDH Operation: %.6fs ± %.6fs\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Println()
}

// Ed25519 implementation
func benchmarkEd25519(numRuns int) {
	algorithmName := "Ed25519"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	var keygenTimes, signTimes, verifyTimes []float64

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Printf("Error generating Ed25519 key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		// Signing
		start = time.Now()
		signature := ed25519.Sign(privateKey, inputManager.Data)
		signTimes = append(signTimes, time.Since(start).Seconds())

		// Verification
		start = time.Now()
		valid := ed25519.Verify(publicKey, inputManager.Data, signature)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("Ed25519 signature verification failed\n")
			continue
		}
	}

	// Store results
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
		PublicKeySize:  ed25519.PublicKeySize,
		PrivateKeySize: ed25519.PrivateKeySize,
		SignatureSize:  ed25519.SignatureSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Data signed:    %d bytes\n", inputManager.SizeBytes)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", result.SignAvg, result.SignStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", result.VerifyAvg, result.VerifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", ed25519.PublicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", ed25519.PrivateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", ed25519.SignatureSize)
	fmt.Println()
}

// CIRCL ML-KEM implementations
func benchmarkCIRCLMLKEM512(numRuns int) {
	algorithmName := "ML-KEM-512"
	fmt.Printf("Benchmarking KEM: %s\n", algorithmName)

	scheme := mlkem512.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	var publicKeySize, privateKeySize, ciphertextSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			ciphertextSize = scheme.CiphertextSize()
		}

		// Encapsulation
		start = time.Now()
		ciphertext, _, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		// Decapsulation
		start = time.Now()
		_, err = scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())
	}

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "KEM",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		EncryptAvg:     average(encapTimes),
		EncryptStd:     stdDev(encapTimes),
		DecryptAvg:     average(decapTimes),
		DecryptStd:     stdDev(decapTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Println()
}

func benchmarkCIRCLMLKEM768(numRuns int) {
	algorithmName := "ML-KEM-768"
	fmt.Printf("Benchmarking KEM: %s\n", algorithmName)

	scheme := mlkem768.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	var publicKeySize, privateKeySize, ciphertextSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			ciphertextSize = scheme.CiphertextSize()
		}

		// Encapsulation
		start = time.Now()
		ciphertext, _, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		// Decapsulation
		start = time.Now()
		_, err = scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())
	}

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "KEM",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		EncryptAvg:     average(encapTimes),
		EncryptStd:     stdDev(encapTimes),
		DecryptAvg:     average(decapTimes),
		DecryptStd:     stdDev(decapTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Println()
}

func benchmarkCIRCLMLKEM1024(numRuns int) {
	algorithmName := "ML-KEM-1024"
	fmt.Printf("Benchmarking KEM: %s\n", algorithmName)

	scheme := mlkem1024.Scheme()
	var keygenTimes, encapTimes, decapTimes []float64
	var publicKeySize, privateKeySize, ciphertextSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKeyPair()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			ciphertextSize = scheme.CiphertextSize()
		}

		// Encapsulation
		start = time.Now()
		ciphertext, _, err := scheme.Encapsulate(publicKey)
		if err != nil {
			fmt.Printf("Error encapsulating: %v\n", err)
			continue
		}
		encapTimes = append(encapTimes, time.Since(start).Seconds())

		// Decapsulation
		start = time.Now()
		_, err = scheme.Decapsulate(privateKey, ciphertext)
		if err != nil {
			fmt.Printf("Error decapsulating: %v\n", err)
			continue
		}
		decapTimes = append(decapTimes, time.Since(start).Seconds())
	}

	// Store results
	result := BenchmarkResult{
		Algorithm:      algorithmName,
		Type:           "Post-Quantum",
		Subtype:        "KEM",
		Language:       "Go",
		InputType:      inputManager.SourceType,
		InputSizeBytes: inputManager.SizeBytes,
		KeyGenAvg:      average(keygenTimes),
		KeyGenStd:      stdDev(keygenTimes),
		EncryptAvg:     average(encapTimes),
		EncryptStd:     stdDev(encapTimes),
		DecryptAvg:     average(decapTimes),
		DecryptStd:     stdDev(decapTimes),
		PublicKeySize:  publicKeySize,
		PrivateKeySize: privateKeySize,
		CiphertextSize: ciphertextSize,
	}

	results = append(results, result)

	fmt.Printf("Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", result.KeyGenAvg, result.KeyGenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", result.EncryptAvg, result.EncryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", result.DecryptAvg, result.DecryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Println()
}

// CIRCL ML-DSA implementations
func benchmarkCIRCLMLDSA44(numRuns int) {
	algorithmName := "ML-DSA-44"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mldsa44.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	var publicKeySize, privateKeySize, signatureSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			signatureSize = scheme.SignatureSize()
		}

		// Signing
		start = time.Now()
		signature := scheme.Sign(privateKey, inputManager.Data, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		// Verification
		start = time.Now()
		valid := scheme.Verify(publicKey, inputManager.Data, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("%s signature verification failed\n", algorithmName)
			continue
		}
	}

	// Store results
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

func benchmarkCIRCLMLDSA65(numRuns int) {
	algorithmName := "ML-DSA-65"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mldsa65.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	var publicKeySize, privateKeySize, signatureSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			signatureSize = scheme.SignatureSize()
		}

		// Signing
		start = time.Now()
		signature := scheme.Sign(privateKey, inputManager.Data, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		// Verification
		start = time.Now()
		valid := scheme.Verify(publicKey, inputManager.Data, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("%s signature verification failed\n", algorithmName)
			continue
		}
	}

	// Store results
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

func benchmarkCIRCLMLDSA87(numRuns int) {
	algorithmName := "ML-DSA-87"
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	scheme := mldsa87.Scheme()
	var keygenTimes, signTimes, verifyTimes []float64
	var publicKeySize, privateKeySize, signatureSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		publicKey, privateKey, err := scheme.GenerateKey()
		if err != nil {
			fmt.Printf("Error generating key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			publicKeySize = scheme.PublicKeySize()
			privateKeySize = scheme.PrivateKeySize()
			signatureSize = scheme.SignatureSize()
		}

		// Signing
		start = time.Now()
		signature := scheme.Sign(privateKey, inputManager.Data, nil)
		signTimes = append(signTimes, time.Since(start).Seconds())

		// Verification
		start = time.Now()
		valid := scheme.Verify(publicKey, inputManager.Data, signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if !valid {
			fmt.Printf("%s signature verification failed\n", algorithmName)
			continue
		}
	}

	// Store results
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

func exportResults(outputDir, prefix string) error {
	timestamp := time.Now().Format("20060102_150405")
	csvFilename := fmt.Sprintf("%s_%s.csv", prefix, timestamp)
	csvPath := filepath.Join(outputDir, csvFilename)

	// Create output directory if it doesn't exist
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %v", err)
	}

	// CSV export
	file, err := os.Create(csvPath)
	if err != nil {
		return fmt.Errorf("failed to create CSV file: %v", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// CSV headers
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

	// Write data rows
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

	// JSON export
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

	fmt.Printf("✓ %d algorithms benchmarked\n", len(results))
	fmt.Printf("✓ Results saved to: %s\n", csvPath)
	fmt.Printf("✓ JSON results saved to: %s\n", jsonPath)

	// Calculate total time
	totalTime := 0.0
	for _, result := range results {
		totalTime += result.KeyGenAvg + result.SignAvg + result.VerifyAvg + result.EncryptAvg + result.DecryptAvg
	}
	fmt.Printf("✓ Total benchmark time: %.3fs\n", totalTime)
	fmt.Printf("✓ Input data: %s (%d bytes)\n", inputManager.SourceType, inputManager.SizeBytes)

	return nil
}

func runClassicalBenchmarks(algorithms []string, numRuns int) {
	fmt.Println("\n=== Classical Cryptography Benchmarks ===")

	fmt.Println("\n--- Key Encapsulation Mechanisms (KEM) ---")

	// RSA-KEM benchmarks
	if shouldRunAlgorithm(algorithms, "RSA-KEM") {
		for _, keySize := range []int{2048, 3072, 4096} {
			benchmarkRSAKEM(keySize, numRuns)
		}
	}

	// ECDH benchmarks
	if shouldRunAlgorithm(algorithms, "ECDH") {
		for _, curve := range []string{"secp256r1", "secp384r1", "secp521r1"} {
			benchmarkECDH(curve, numRuns)
		}
	}

	fmt.Println("\n--- Digital Signature Algorithms ---")

	// RSA-PSS benchmarks
	if shouldRunAlgorithm(algorithms, "RSA-PSS") {
		for _, keySize := range []int{2048, 3072, 4096} {
			benchmarkRSAPSS(keySize, numRuns)
		}
	}

	// Ed25519 benchmark
	if shouldRunAlgorithm(algorithms, "Ed25519") {
		benchmarkEd25519(numRuns)
	}
}

func runPostQuantumBenchmarks(algorithms []string, numRuns int) {
	fmt.Println("\n=== Post-Quantum Cryptography Benchmarks ===")
	fmt.Println("\n--- CIRCL Post-Quantum Algorithms ---")

	fmt.Println("\n--- CIRCL ML-KEM Key Encapsulation Mechanisms ---")
	if shouldRunAlgorithm(algorithms, "ML-KEM") {
		benchmarkCIRCLMLKEM512(numRuns)
		benchmarkCIRCLMLKEM768(numRuns)
		benchmarkCIRCLMLKEM1024(numRuns)
	}

	fmt.Println("\n--- CIRCL ML-DSA Digital Signature Algorithms ---")
	if shouldRunAlgorithm(algorithms, "ML-DSA") {
		benchmarkCIRCLMLDSA44(numRuns)
		benchmarkCIRCLMLDSA65(numRuns)
		benchmarkCIRCLMLDSA87(numRuns)
	}

	// SPHINCS+ supprimé - problèmes d'API avec la librairie
	fmt.Println("\n--- SPHINCS+ implementation skipped (API compatibility issues) ---")
}

// Modifiez aussi la fonction checkLibraryAvailability :
func checkLibraryAvailability() {
	fmt.Println("Checking library availability...")
	fmt.Println("CIRCL library is available")
	fmt.Println("")
	fmt.Println("Library availability:")
	fmt.Println("  CIRCL: true")
	fmt.Println("  SPHINCSPLUS-golang: false (API compatibility issues)")
	fmt.Println("  liboqs-go: false (skipped on Windows)")
}

// RSA-PSS corrigé :
func benchmarkRSAPSS(keySize int, numRuns int) {
	algorithmName := fmt.Sprintf("RSA-PSS-%d", keySize)
	fmt.Printf("Benchmarking Signature: %s\n", algorithmName)

	var keygenTimes, signTimes, verifyTimes []float64
	var publicKeySize, privateKeySize, signatureSize int

	for run := 1; run <= numRuns; run++ {
		logProgress("", run, numRuns)

		// Key Generation
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			fmt.Printf("Error generating RSA key: %v\n", err)
			continue
		}
		keygenTimes = append(keygenTimes, time.Since(start).Seconds())

		if run == 1 {
			// FIXÉ: x509.MarshalPKCS1PrivateKey retourne seulement []byte
			privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
			privateKeySize = len(privateKeyBytes)
			publicKeyBytes, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
			publicKeySize = len(publicKeyBytes)
		}

		// Hash the message
		hash := sha256.Sum256(inputManager.Data)

		// Signing
		start = time.Now()
		signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], nil)
		if err != nil {
			fmt.Printf("Error signing: %v\n", err)
			continue
		}
		signTimes = append(signTimes, time.Since(start).Seconds())

		if run == 1 {
			signatureSize = len(signature)
		}

		// Verification
		start = time.Now()
		err = rsa.VerifyPSS(&privateKey.PublicKey, crypto.SHA256, hash[:], signature, nil)
		verifyTimes = append(verifyTimes, time.Since(start).Seconds())

		if err != nil {
			fmt.Printf("RSA-PSS signature verification failed\n")
			continue
		}
	}

	// Store results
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

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: go run webapp_runner.go --runs <num> --algorithms <algs> --output-dir <dir> --prefix <prefix> --input-size <size> --data-type <type>")
	}

	// Parse command line arguments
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
				generateTestData(size, "text")
				i++
			}
		case "--data-type":
			if i+1 < len(os.Args) {
				i++
			}
		}
	}

	// Set defaults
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

	// Initialize test data if not set
	if len(inputManager.Data) == 0 {
		generateTestData(1024, "text")
	}

	fmt.Println("Starting Cryptographic Benchmarks v2.0 (Windows)")
	fmt.Printf("Number of runs per algorithm: %d\n", config.NumRuns)
	fmt.Printf("Algorithms: %s\n", config.Algorithms)
	fmt.Printf("Output directory: %s\n", config.OutputDir)
	fmt.Printf("System information: %s %s (%s)\n", runtime.GOOS, runtime.GOARCH, runtime.Version())

	checkLibraryAvailability()

	fmt.Printf("Input data information:\n")
	fmt.Printf("  Source: %s\n", inputManager.SourceType)
	fmt.Printf("  Size: %d bytes\n", inputManager.SizeBytes)

	algorithms := parseAlgorithms(config.Algorithms)

	// Run classical algorithms
	if classicalAlgs, exists := algorithms["classical"]; exists {
		runClassicalBenchmarks(classicalAlgs, config.NumRuns)
	}

	// Run post-quantum algorithms
	if pqAlgs, exists := algorithms["postQuantum"]; exists {
		runPostQuantumBenchmarks(pqAlgs, config.NumRuns)
	}

	// Export results
	if err := exportResults(config.OutputDir, config.Prefix); err != nil {
		log.Fatalf("Failed to export results: %v", err)
	}

	fmt.Println("✓ Benchmarks completed successfully!")
}

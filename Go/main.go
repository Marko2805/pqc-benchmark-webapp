package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"time"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

const (
	NUM_RUNS   = 5 // Nombre d'exécutions pour chaque algorithme
	MESSAGE    = "Alice and Bob walk into a cryptography conference. Alice whispers to Bob, \"I just developed an unbreakable encryption scheme!\"Bob replies, \"That's great! Who did you tell?\"Alice says, \"I only told Eve.\"Bob sighs and says, \"Well, now the whole world knows.\""
	OUTPUT_DIR = "./Go/results" // Dossier de sortie pour les résultats
)

// Structure pour stocker les résultats des benchmarks
type BenchmarkResult struct {
	Algorithm          string
	Type               string  // "Classical" ou "Post-Quantum"
	Subtype            string  // "KEM" ou "Signature"
	KeyGenAvg          float64 // en secondes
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

// Stockage global des résultats
var results []BenchmarkResult

// Benchmark des algorithmes KEM post-quantiques
func benchmarkPQKEM(kemName string) {
	fmt.Printf("\nBenchmarking KEM: %s\n", kemName)

	// Variables pour stocker les temps et calculs statistiques
	keygenTimes := make([]float64, NUM_RUNS)
	encapTimes := make([]float64, NUM_RUNS)
	decapTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, ciphertextSize, sharedSecretSize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Initialiser le KEM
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

		// Génération des clés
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

		// Décapsulation
		start = time.Now()
		sharedSecretClient, err := client.DecapSecret(ciphertext)
		if err != nil {
			log.Fatalf("Error during decapsulation: %v", err)
		}
		decapTime := time.Since(start).Seconds()
		decapTimes[i] = decapTime

		// Vérification
		if !bytes.Equal(sharedSecretClient, sharedSecretServer) {
			log.Fatal("Shared secrets don't match!")
		}

		// Stocker les tailles (une seule fois suffit)
		if i == 0 {
			publicKeySize = len(publicKey)
			secretKeySize = len(secretKey)
			ciphertextSize = len(ciphertext)
			sharedSecretSize = len(sharedSecretServer)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	encapAvg := average(encapTimes)
	encapStd := stdDev(encapTimes)
	decapAvg := average(decapTimes)
	decapStd := stdDev(decapTimes)

	// Stocker les résultats
	result := BenchmarkResult{
		Algorithm:      kemName,
		Type:           "Post-Quantum",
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

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", kemName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", encapAvg, encapStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", decapAvg, decapStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Printf("    Shared Secret:  %d bytes\n", sharedSecretSize)
}

// Benchmark des algorithmes de signature post-quantiques
func benchmarkPQSig(sigName string) {
	fmt.Printf("\nBenchmarking Signature: %s\n", sigName)

	// Variables pour stocker les temps et calculs statistiques
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var publicKeySize, secretKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Initialiser la signature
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

		// Génération des clés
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

		// Vérification
		start = time.Now()
		isValid, err := verifier.Verify(msgBytes, signature, publicKey)
		if err != nil || !isValid {
			log.Fatalf("Error verifying signature: %v, valid: %v", err, isValid)
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Stocker les tailles (une seule fois suffit)
		if i == 0 {
			publicKeySize = len(publicKey)
			secretKeySize = len(secretKey)
			signatureSize = len(signature)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Stocker les résultats
	result := BenchmarkResult{
		Algorithm:      sigName,
		Type:           "Post-Quantum",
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

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", sigName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", secretKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Exporter les résultats vers un fichier CSV
func exportResults() {
	// Créer le dossier de sortie s'il n'existe pas
	if err := os.MkdirAll(OUTPUT_DIR, 0755); err != nil {
		log.Fatalf("Error creating output directory: %v", err)
	}

	// Générer le nom de fichier avec un timestamp
	timestamp := time.Now().Format("20060102_150405")
	filename := filepath.Join(OUTPUT_DIR, fmt.Sprintf("crypto_comparison_%s.csv", timestamp))

	// Créer le fichier CSV
	file, err := os.Create(filename)
	if err != nil {
		log.Fatalf("Error creating CSV file: %v", err)
	}
	defer file.Close()

	// Préparer le writer CSV
	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Écrire l'en-tête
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

	// Écrire les données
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

// Fonction principale pour exécuter les benchmarks
func runBenchmarks() {
	fmt.Println("Starting Cryptographic Algorithm Benchmarks")
	fmt.Printf("Number of runs per algorithm: %d\n", NUM_RUNS)
	fmt.Printf("System information: %s %s (%s)\n", runtime.GOOS, runtime.GOARCH, runtime.Version())

	// Algorithmes classiques
	fmt.Println("\n=== Classical Cryptography Benchmarks ===")

	// RSA pour KEM et signature
	fmt.Println("\n--- Classical Key Encapsulation Mechanisms (KEM) ---")
	// RSA KEM
	benchmarkRSAKEM(2048)
	benchmarkRSAKEM(3072)
	benchmarkRSAKEM(4096)

	// ECDH
	benchmarkECDH(elliptic.P256(), "P256")
	benchmarkECDH(elliptic.P384(), "P384")

	// Signatures classiques
	fmt.Println("\n--- Classical Digital Signature Algorithms ---")
	// RSA-PSS
	benchmarkRSAPSS(2048)
	benchmarkRSAPSS(3072)
	benchmarkRSAPSS(4096)

	// Ed25519
	benchmarkEd25519()

	// Post-quantum algorithms
	// Vérifier si la bibliothèque liboqs est disponible
	var liboqsAvailable bool
	defer func() {
		if r := recover(); r != nil {
			fmt.Println("liboqs library not available, skipping post-quantum algorithms")
			liboqsAvailable = false
		}
	}()

	// Test si liboqs est utilisable
	try := func() {
		liboqsVersion := oqs.LiboqsVersion()
		if liboqsVersion != "" {
			liboqsAvailable = true
			fmt.Printf("\nliboqs version: %s\n", liboqsVersion)
		}
	}
	try()

	if liboqsAvailable {
		fmt.Println("\n=== Post-Quantum Cryptography Benchmarks ===")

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
			"ML-DSA-44", // Dilithium2
			"ML-DSA-65", // Dilithium3
			"ML-DSA-87", // Dilithium5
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

	// Exporter les résultats
	if len(results) > 0 {
		exportResults()
	} else {
		fmt.Println("\nNo benchmarks completed successfully.")
	}
}

// Fonctions utilitaires pour les calculs statistiques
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

// Benchmark RSA KEM (simule le KEM avec RSA-OAEP)
func benchmarkRSAKEM(keySize int) {
	algorithmName := fmt.Sprintf("RSA-KEM-%d", keySize)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables pour stocker les temps
	keygenTimes := make([]float64, NUM_RUNS)
	encryptTimes := make([]float64, NUM_RUNS)
	decryptTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, ciphertextSize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Génération de clé
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			log.Fatalf("Error generating RSA key: %v", err)
		}
		publicKey := &privateKey.PublicKey
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Obtenir les tailles des clés
		privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			log.Fatalf("Error marshaling public key: %v", err)
		}

		// Générer une clé de session aléatoire (simuler le KEM)
		sessionKey := make([]byte, 32) // Clé de 256 bits
		_, err = rand.Read(sessionKey)
		if err != nil {
			log.Fatalf("Error generating random session key: %v", err)
		}

		// Chiffrement (encapsulation)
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

		// Déchiffrement (décapsulation)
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

		// Vérifier que la clé est correctement récupérée
		if !bytes.Equal(decryptedKey, sessionKey) {
			log.Fatal("RSA KEM decryption failed!")
		}

		// Récupérer les tailles (une seule fois suffit)
		if i == 0 {
			privateKeySize = len(privateKeyBytes)
			publicKeySize = len(publicKeyBytes)
			ciphertextSize = len(ciphertext)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	encryptAvg := average(encryptTimes)
	encryptStd := stdDev(encryptTimes)
	decryptAvg := average(decryptTimes)
	decryptStd := stdDev(decryptTimes)

	// Stocker les résultats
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
		CiphertextOverhead: ciphertextSize - 32, // Taille du ciphertext - taille de la clé de session
	}

	results = append(results, result)

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Encapsulation:  %.6fs ± %.6fs\n", encryptAvg, encryptStd)
	fmt.Printf("    Decapsulation:  %.6fs ± %.6fs\n", decryptAvg, decryptStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Ciphertext:     %d bytes\n", ciphertextSize)
	fmt.Printf("    Overhead:       %d bytes\n", ciphertextSize-32)
}

// Benchmark RSA PSS pour la signature numérique
func benchmarkRSAPSS(keySize int) {
	algorithmName := fmt.Sprintf("RSA-PSS-%d", keySize)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables pour stocker les temps
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Génération de clé
		start := time.Now()
		privateKey, err := rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			log.Fatalf("Error generating RSA key: %v", err)
		}
		publicKey := &privateKey.PublicKey
		keygenTime := time.Since(start).Seconds()
		keygenTimes[i] = keygenTime

		// Obtenir les tailles des clés
		privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
		publicKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
		if err != nil {
			log.Fatalf("Error marshaling public key: %v", err)
		}

		// Hachage du message
		hash := sha256.Sum256(msgBytes)

		// Signature
		start = time.Now()
		signature, err := rsa.SignPSS(rand.Reader, privateKey, crypto.SHA256, hash[:], nil)
		if err != nil {
			log.Fatalf("Error signing: %v", err)
		}
		signTime := time.Since(start).Seconds()
		signTimes[i] = signTime

		// Vérification
		start = time.Now()
		err = rsa.VerifyPSS(publicKey, crypto.SHA256, hash[:], signature, nil)
		if err != nil {
			log.Fatalf("Error verifying signature: %v", err)
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Récupérer les tailles (une seule fois suffit)
		if i == 0 {
			privateKeySize = len(privateKeyBytes)
			publicKeySize = len(publicKeyBytes)
			signatureSize = len(signature)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Stocker les résultats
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

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

// Benchmark ECDH pour l'échange de clés
func benchmarkECDH(curve elliptic.Curve, curveName string) {
	algorithmName := fmt.Sprintf("ECDH-%s", curveName)
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables pour stocker les temps
	keygenTimes := make([]float64, NUM_RUNS)
	exchangeTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize int

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Génération de clé pour Alice
		start := time.Now()
		privateKeyAlice, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
		if err != nil {
			log.Fatalf("Error generating EC key for Alice: %v", err)
		}
		publicKeyAlice := elliptic.Marshal(curve, x, y)
		keygenTimeAlice := time.Since(start).Seconds()

		// Génération de clé pour Bob
		start = time.Now()
		privateKeyBob, x, y, err := elliptic.GenerateKey(curve, rand.Reader)
		if err != nil {
			log.Fatalf("Error generating EC key for Bob: %v", err)
		}
		publicKeyBob := elliptic.Marshal(curve, x, y)
		keygenTimeBob := time.Since(start).Seconds()

		keygenTimes[i] = (keygenTimeAlice + keygenTimeBob) / 2 // Moyenne des deux

		// Échange de clé (Alice)
		start = time.Now()
		x1, y1 := elliptic.Unmarshal(curve, publicKeyBob)
		if x1 == nil {
			log.Fatal("Error unmarshalling Bob's public key")
		}
		sharedKeyAlice, _ := curve.ScalarMult(x1, y1, privateKeyAlice)
		exchangeTimeAlice := time.Since(start).Seconds()

		// Échange de clé (Bob)
		start = time.Now()
		x2, y2 := elliptic.Unmarshal(curve, publicKeyAlice)
		if x2 == nil {
			log.Fatal("Error unmarshalling Alice's public key")
		}
		sharedKeyBob, _ := curve.ScalarMult(x2, y2, privateKeyBob)
		exchangeTimeBob := time.Since(start).Seconds()

		exchangeTimes[i] = (exchangeTimeAlice + exchangeTimeBob) / 2 // Moyenne des deux

		// Vérifier que les clés partagées sont identiques
		if sharedKeyAlice.Cmp(sharedKeyBob) != 0 {
			log.Fatal("ECDH key exchange failed! Shared keys don't match")
		}

		// Récupérer les tailles (une seule fois suffit)
		if i == 0 {
			privateKeySize = len(privateKeyAlice)
			publicKeySize = len(publicKeyAlice)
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

// Benchmark Ed25519 pour la signature numérique
func benchmarkEd25519() {
	algorithmName := "Ed25519"
	fmt.Printf("\nBenchmarking %s...\n", algorithmName)

	// Variables pour stocker les temps
	keygenTimes := make([]float64, NUM_RUNS)
	signTimes := make([]float64, NUM_RUNS)
	verifyTimes := make([]float64, NUM_RUNS)

	var privateKeySize, publicKeySize, signatureSize int
	msgBytes := []byte(MESSAGE)

	for i := 0; i < NUM_RUNS; i++ {
		fmt.Printf("  Run %d/%d...\n", i+1, NUM_RUNS)

		// Génération de clé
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

		// Vérification
		start = time.Now()
		valid := ed25519.Verify(publicKey, msgBytes, signature)
		if !valid {
			log.Fatal("Ed25519 signature verification failed!")
		}
		verifyTime := time.Since(start).Seconds()
		verifyTimes[i] = verifyTime

		// Récupérer les tailles (une seule fois suffit)
		if i == 0 {
			privateKeySize = len(privateKey)
			publicKeySize = len(publicKey)
			signatureSize = len(signature)
		}
	}

	// Calculer les moyennes et écarts-types
	keygenAvg := average(keygenTimes)
	keygenStd := stdDev(keygenTimes)
	signAvg := average(signTimes)
	signStd := stdDev(signTimes)
	verifyAvg := average(verifyTimes)
	verifyStd := stdDev(verifyTimes)

	// Stocker les résultats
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

	// Afficher les résultats
	fmt.Printf("  Results for %s:\n", algorithmName)
	fmt.Printf("    Key Generation: %.6fs ± %.6fs\n", keygenAvg, keygenStd)
	fmt.Printf("    Signing:        %.6fs ± %.6fs\n", signAvg, signStd)
	fmt.Printf("    Verification:   %.6fs ± %.6fs\n", verifyAvg, verifyStd)
	fmt.Printf("    Public Key:     %d bytes\n", publicKeySize)
	fmt.Printf("    Private Key:    %d bytes\n", privateKeySize)
	fmt.Printf("    Signature:      %d bytes\n", signatureSize)
}

func main() {
	fmt.Printf("Starting Cryptographic Benchmarks\n")
	runBenchmarks()
}

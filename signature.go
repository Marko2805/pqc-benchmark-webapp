package main

import (
	"fmt"
	"log"
	"time"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

const (
	ITERATIONS = 100 // Nombre d'itérations pour chaque test
	MESSAGE    = "This is a test message for digital signature benchmark"
)

// Résultats des benchmarks
type BenchmarkResult struct {
	KeyGenTotal   time.Duration
	SignTotal     time.Duration
	VerifyTotal   time.Duration
	KeyGenMin     time.Duration
	SignMin       time.Duration
	VerifyMin     time.Duration
	KeyGenMax     time.Duration
	SignMax       time.Duration
	VerifyMax     time.Duration
	PublicKeySize int
	SignatureSize int
}

func (r BenchmarkResult) KeyGenAvg() time.Duration {
	return r.KeyGenTotal / ITERATIONS
}

func (r BenchmarkResult) SignAvg() time.Duration {
	return r.SignTotal / ITERATIONS
}

func (r BenchmarkResult) VerifyAvg() time.Duration {
	return r.VerifyTotal / ITERATIONS
}

// testSignature effectue les tests pour un algorithme de signature spécifique
func testSignature(sigName string) {
	// Vérifier si l'algorithme est disponible
	if !oqs.IsSigEnabled(sigName) {
		fmt.Printf("\n=== Algorithm %s is not enabled in this build ===\n", sigName)
		return
	}

	fmt.Printf("\n=== Testing %s (%d iterations) ===\n", sigName, ITERATIONS)

	// Résultats
	result := BenchmarkResult{
		KeyGenMin: time.Hour,
		SignMin:   time.Hour,
		VerifyMin: time.Hour,
	}

	// Message à signer
	msg := []byte(MESSAGE)

	// Variables pour stocker les tailles
	var publicKeySize, signatureSize int

	// Exécuter les tests plusieurs fois
	for i := 0; i < ITERATIONS; i++ {
		// Créer une nouvelle instance pour chaque itération
		signer := oqs.Signature{}
		defer signer.Clean()
		if err := signer.Init(sigName, nil); err != nil {
			log.Fatal(err)
		}

		verifier := oqs.Signature{}
		defer verifier.Clean()
		if err := verifier.Init(sigName, nil); err != nil {
			log.Fatal(err)
		}

		// Génération des clés
		startGen := time.Now()
		publicKey, err := signer.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		keyGenTime := time.Since(startGen)

		// Signature
		startSign := time.Now()
		signature, err := signer.Sign(msg)
		if err != nil {
			log.Fatal(err)
		}
		signTime := time.Since(startSign)

		// Vérification
		startVerify := time.Now()
		isValid, err := verifier.Verify(msg, signature, publicKey)
		if err != nil {
			log.Fatal(err)
		}
		verifyTime := time.Since(startVerify)

		if !isValid {
			log.Fatal("Signature verification failed!")
		}

		// Mettre à jour les résultats
		result.KeyGenTotal += keyGenTime
		result.SignTotal += signTime
		result.VerifyTotal += verifyTime

		// Mettre à jour les min/max
		if keyGenTime < result.KeyGenMin {
			result.KeyGenMin = keyGenTime
		}
		if signTime < result.SignMin {
			result.SignMin = signTime
		}
		if verifyTime < result.VerifyMin {
			result.VerifyMin = verifyTime
		}

		if keyGenTime > result.KeyGenMax {
			result.KeyGenMax = keyGenTime
		}
		if signTime > result.SignMax {
			result.SignMax = signTime
		}
		if verifyTime > result.VerifyMax {
			result.VerifyMax = verifyTime
		}

		// Stocker les tailles (une seule fois suffit)
		if i == 0 {
			publicKeySize = len(publicKey)
			signatureSize = len(signature)
		}
	}

	// Stocker les tailles dans les résultats
	result.PublicKeySize = publicKeySize
	result.SignatureSize = signatureSize

	// Affichage des résultats
	fmt.Println("\nPerformance metrics (averaged over", ITERATIONS, "iterations):")
	fmt.Printf("- Key generation: avg=%v min=%v max=%v\n",
		result.KeyGenAvg(), result.KeyGenMin, result.KeyGenMax)
	fmt.Printf("- Signature: avg=%v min=%v max=%v\n",
		result.SignAvg(), result.SignMin, result.SignMax)
	fmt.Printf("- Verification: avg=%v min=%v max=%v\n",
		result.VerifyAvg(), result.VerifyMin, result.VerifyMax)
	fmt.Printf("- Total avg time per operation: %v\n",
		result.KeyGenAvg()+result.SignAvg()+result.VerifyAvg())

	fmt.Println("\nKey and signature sizes:")
	fmt.Printf("- Public key: %d bytes\n", result.PublicKeySize)
	fmt.Printf("- Signature: %d bytes\n", result.SignatureSize)

	// Créer une nouvelle instance pour obtenir les détails
	details := oqs.Signature{}
	if err := details.Init(sigName, nil); err != nil {
		log.Fatal(err)
	}
	defer details.Clean()

	fmt.Println("\nAlgorithm details:")
	fmt.Println(details.Details())
}

func main() {
	fmt.Printf("liboqs version: %s\n", oqs.LiboqsVersion())

	// Liste des algorithmes à tester
	algorithms := []string{
		// Dilithium (différentes variantes)
		"ML-DSA-44", // Dilithium2
		"ML-DSA-65", // Dilithium3
		"ML-DSA-87", // Dilithium5

		// Falcon
		"Falcon-512",
		"Falcon-1024",

		// SPHINCS+
		"SPHINCS+-SHA2-128s-simple",
		"SPHINCS+-SHA2-256s-simple",
	}

	for _, alg := range algorithms {
		testSignature(alg)
	}

	// Afficher la liste complète des algorithmes disponibles
	fmt.Println("\nTous les algorithmes de signature disponibles:")
	fmt.Println(oqs.EnabledSigs())

	fmt.Println("\nBenchmark completed successfully!")
}

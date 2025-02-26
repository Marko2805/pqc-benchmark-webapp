package main

import (
	"bytes"
	"fmt"
	"log"
	"time"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

const (
	ITERATIONS = 100 // Nombre d'itérations pour chaque test
)

// Résultats des benchmarks
type BenchmarkResult struct {
	KeyGenTotal      time.Duration
	EncapsTotal      time.Duration
	DecapsTotal      time.Duration
	KeyGenMin        time.Duration
	EncapsMin        time.Duration
	DecapsMin        time.Duration
	KeyGenMax        time.Duration
	EncapsMax        time.Duration
	DecapsMax        time.Duration
	PublicKeySize    int
	CiphertextSize   int
	SharedSecretSize int
}

func (r BenchmarkResult) KeyGenAvg() time.Duration {
	return r.KeyGenTotal / ITERATIONS
}

func (r BenchmarkResult) EncapsAvg() time.Duration {
	return r.EncapsTotal / ITERATIONS
}

func (r BenchmarkResult) DecapsAvg() time.Duration {
	return r.DecapsTotal / ITERATIONS
}

// testKEM effectue les tests pour une variante spécifique de ML-KEM
func testKEM(kemName string) {
	fmt.Printf("\n=== Testing %s (%d iterations) ===\n", kemName, ITERATIONS)

	// Résultats
	result := BenchmarkResult{
		KeyGenMin: time.Hour,
		EncapsMin: time.Hour,
		DecapsMin: time.Hour,
	}

	// Variables pour stocker les tailles
	var publicKeySize, ciphertextSize, sharedSecretSize int

	// Exécuter les tests plusieurs fois
	for i := 0; i < ITERATIONS; i++ {
		// Créer une nouvelle instance pour chaque itération
		client := oqs.KeyEncapsulation{}
		defer client.Clean()
		if err := client.Init(kemName, nil); err != nil {
			log.Fatal(err)
		}

		server := oqs.KeyEncapsulation{}
		defer server.Clean()
		if err := server.Init(kemName, nil); err != nil {
			log.Fatal(err)
		}

		// Génération des clés
		startGen := time.Now()
		publicKey, err := client.GenerateKeyPair()
		if err != nil {
			log.Fatal(err)
		}
		keyGenTime := time.Since(startGen)

		// Encapsulation
		startEncap := time.Now()
		ciphertext, sharedSecretServer, err := server.EncapSecret(publicKey)
		if err != nil {
			log.Fatal(err)
		}
		encapTime := time.Since(startEncap)

		// Décapsulation
		startDecap := time.Now()
		sharedSecretClient, err := client.DecapSecret(ciphertext)
		if err != nil {
			log.Fatal(err)
		}
		decapTime := time.Since(startDecap)

		// Vérification
		if !bytes.Equal(sharedSecretClient, sharedSecretServer) {
			log.Fatal("Shared secrets don't match!")
		}

		// Mettre à jour les résultats
		result.KeyGenTotal += keyGenTime
		result.EncapsTotal += encapTime
		result.DecapsTotal += decapTime

		// Mettre à jour les min/max
		if keyGenTime < result.KeyGenMin {
			result.KeyGenMin = keyGenTime
		}
		if encapTime < result.EncapsMin {
			result.EncapsMin = encapTime
		}
		if decapTime < result.DecapsMin {
			result.DecapsMin = decapTime
		}

		if keyGenTime > result.KeyGenMax {
			result.KeyGenMax = keyGenTime
		}
		if encapTime > result.EncapsMax {
			result.EncapsMax = encapTime
		}
		if decapTime > result.DecapsMax {
			result.DecapsMax = decapTime
		}

		// Stocker les tailles (une seule fois suffit)
		if i == 0 {
			publicKeySize = len(publicKey)
			ciphertextSize = len(ciphertext)
			sharedSecretSize = len(sharedSecretServer)
		}
	}

	// Stocker les tailles dans les résultats
	result.PublicKeySize = publicKeySize
	result.CiphertextSize = ciphertextSize
	result.SharedSecretSize = sharedSecretSize

	// Affichage des résultats
	fmt.Println("\nPerformance metrics (averaged over", ITERATIONS, "iterations):")
	fmt.Printf("- Key generation: avg=%v min=%v max=%v\n",
		result.KeyGenAvg(), result.KeyGenMin, result.KeyGenMax)
	fmt.Printf("- Encapsulation: avg=%v min=%v max=%v\n",
		result.EncapsAvg(), result.EncapsMin, result.EncapsMax)
	fmt.Printf("- Decapsulation: avg=%v min=%v max=%v\n",
		result.DecapsAvg(), result.DecapsMin, result.DecapsMax)
	fmt.Printf("- Total avg time per operation: %v\n",
		result.KeyGenAvg()+result.EncapsAvg()+result.DecapsAvg())

	fmt.Println("\nKey sizes:")
	fmt.Printf("- Public key: %d bytes\n", result.PublicKeySize)
	fmt.Printf("- Ciphertext: %d bytes\n", result.CiphertextSize)
	fmt.Printf("- Shared secret: %d bytes\n", result.SharedSecretSize)

	// Créer une nouvelle instance pour obtenir les détails
	details := oqs.KeyEncapsulation{}
	if err := details.Init(kemName, nil); err != nil {
		log.Fatal(err)
	}
	defer details.Clean()

	fmt.Println("\nAlgorithm details:")
	fmt.Println(details.Details())
}

func main() {
	fmt.Printf("liboqs version: %s\n", oqs.LiboqsVersion())

	// Test toutes les variantes de ML-KEM
	variants := []string{
		"ML-KEM-512",
		"ML-KEM-768",
		"ML-KEM-1024",
	}

	for _, variant := range variants {
		testKEM(variant)
	}

	fmt.Println("\nBenchmark completed successfully!")
}

use std::time::{Duration, Instant};
use std::fs::{self, File};
use std::path::Path;
use std::error::Error;
use chrono::Local;
use rand::rngs::OsRng;
use serde::{Serialize, Deserialize};
use csv::Writer;
use rsa::{RsaPrivateKey, RsaPublicKey};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use sha2::{Sha256};
use p256::ecdh::{EphemeralSecret as P256EphemeralSecret};
use p384::ecdh::{EphemeralSecret as P384EphemeralSecret};
use ed25519_dalek::{Signer, Verifier, SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use rsa::signature::{Keypair, RandomizedSigner, SignatureEncoding};
use rsa::pss::{BlindedSigningKey};
use oqs::kem;
use oqs::sig;

// Constants
const NUM_RUNS: usize = 5;
const MESSAGE: &[u8] = b"Alice and Bob walk into a cryptography conference. Alice whispers to Bob, \"I just developed an unbreakable encryption scheme!\"Bob replies, \"That's great! Who did you tell?\"Alice says, \"I only told Eve.\"Bob sighs and says, \"Well, now the whole world knows.\"";
const OUTPUT_DIR: &str = "./results";

#[derive(Debug, Serialize, Deserialize)]
struct BenchmarkResult {
    algorithm: String,
    #[serde(rename = "type")]
    algorithm_type: String,
    subtype: String,
    keygen_avg: Option<f64>,
    keygen_std: Option<f64>,
    sign_avg: Option<f64>,
    sign_std: Option<f64>,
    verify_avg: Option<f64>,
    verify_std: Option<f64>,
    encrypt_avg: Option<f64>,
    encrypt_std: Option<f64>,
    decrypt_avg: Option<f64>,
    decrypt_std: Option<f64>,
    public_key_size: Option<usize>,
    private_key_size: Option<usize>,
    signature_size: Option<usize>,
    ciphertext_size: Option<usize>,
    ciphertext_overhead: Option<usize>,
}

// Helper for error handling
fn oqs_err_to_io_err<T>(result: Result<T, oqs::Error>) -> Result<T, Box<dyn std::error::Error>> {
    result.map_err(|e| {
        Box::new(std::io::Error::new(std::io::ErrorKind::Other, format!("OQS error: {:?}", e))) as Box<dyn std::error::Error>
    })
}
// Calculate mean of a vector of durations in seconds
fn mean_duration(durations: &[Duration]) -> f64 {
    if durations.is_empty() {
        return 0.0;
    }
    let sum: Duration = durations.iter().sum();
    sum.as_secs_f64() / durations.len() as f64
}

// Calculate standard deviation of a vector of durations in seconds
fn std_dev_duration(durations: &[Duration], mean: f64) -> f64 {
    if durations.len() <= 1 {
        return 0.0;
    }
    
    let variance: f64 = durations.iter()
        .map(|d| {
            let diff = d.as_secs_f64() - mean;
            diff * diff
        })
        .sum::<f64>() / (durations.len() - 1) as f64;
    
    variance.sqrt()
}

// Benchmark RSA KEM (Key Encapsulation Mechanism)
fn benchmark_rsa_kem(key_size: usize) -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = format!("RSA-KEM-{}", key_size);
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut encrypt_times = Vec::with_capacity(NUM_RUNS);
    let mut decrypt_times = Vec::with_capacity(NUM_RUNS);
    
    let mut public_key_size = 0;
    let mut private_key_size = 0;
    let mut ciphertext_size = 0;
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let private_key = RsaPrivateKey::new(&mut OsRng, key_size)?;
        let public_key = RsaPublicKey::from(&private_key);
        keygen_times.push(start.elapsed());
        
        // Get key sizes
        let private_der = private_key.to_pkcs8_der()?;
        let public_der = public_key.to_public_key_der()?;
        private_key_size = private_der.as_bytes().len();
        public_key_size = public_der.as_bytes().len();
        
        // Generate a random key to encapsulate (simulate KEM)
        let session_key = rand::random::<[u8; 32]>();  // 256-bit session key
        
        // Encryption (encapsulation)
        let padding = rsa::Oaep::new::<sha2::Sha256>();
        let start = Instant::now();
        let ciphertext = public_key.encrypt(&mut OsRng, padding, &session_key)?;
        encrypt_times.push(start.elapsed());
        
        // Decryption (decapsulation)
        let padding = rsa::Oaep::new::<sha2::Sha256>();
        let start = Instant::now();
        let decrypted_key = private_key.decrypt(padding, &ciphertext)?;
        decrypt_times.push(start.elapsed());
        
        ciphertext_size = ciphertext.len();
        
        assert_eq!(decrypted_key, session_key, "RSA KEM decryption failed!");
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let encrypt_avg = mean_duration(&encrypt_times);
    let encrypt_std = std_dev_duration(&encrypt_times, encrypt_avg);
    let decrypt_avg = mean_duration(&decrypt_times);
    let decrypt_std = std_dev_duration(&decrypt_times, decrypt_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.clone(),
        algorithm_type: "Classical".to_string(),
        subtype: "KEM".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: None,
        sign_std: None,
        verify_avg: None,
        verify_std: None,
        encrypt_avg: Some(encrypt_avg),
        encrypt_std: Some(encrypt_std),
        decrypt_avg: Some(decrypt_avg),
        decrypt_std: Some(decrypt_std),
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: None,
        ciphertext_size: Some(ciphertext_size),
        ciphertext_overhead: Some(ciphertext_size - 32), // 32 bytes session key
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", encrypt_avg, encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", decrypt_avg, decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    println!("    Overhead:       {} bytes", ciphertext_size - 32);
    
    Ok(result)
}

// Export results to CSV
fn export_results(results: &[BenchmarkResult]) -> Result<String, Box<dyn Error>> {
    // Create output directory if it doesn't exist
    if !Path::new(OUTPUT_DIR).exists() {
        fs::create_dir_all(OUTPUT_DIR)?;
    }
    
    // Generate timestamp for filename
    let timestamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let filename = format!("{}/crypto_comparison_{}.csv", OUTPUT_DIR, timestamp);
    
    // Create CSV writer
    let file = File::create(&filename)?;
    let mut wtr = Writer::from_writer(file);
    
    // Write results
    for result in results {
        wtr.serialize(result)?;
    }
    
    wtr.flush()?;
    println!("\nResults exported to {}", filename);
    
    Ok(filename)
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("Starting Cryptographic Algorithm Benchmarks");
    println!("Number of runs per algorithm: {}", NUM_RUNS);
    println!("System information: {} {}", std::env::consts::OS, std::env::consts::ARCH);

    let mut results = Vec::new();
    
    // Classical algorithms
    println!("\n=== Classical Cryptography Benchmarks ===");
    
    // RSA
    println!("\n--- Key Encapsulation Mechanisms (KEM) ---");
    match benchmark_rsa_kem(2048) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-KEM-2048: {}", e),
    }
    
    match benchmark_rsa_kem(3072) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-KEM-3072: {}", e),
    }
    
    match benchmark_rsa_kem(4096) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-KEM-4096: {}", e),
    }
    
    // ECDH
    match benchmark_ecdh_p256() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ECDH-P256: {}", e),
    }
    
    match benchmark_ecdh_p384() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ECDH-P384: {}", e),
    }
    
    // Signature algorithms
    println!("\n--- Digital Signature Algorithms ---");
    // RSA-PSS
    match benchmark_rsa_pss(2048) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-PSS-2048: {}", e),
    }
    
    match benchmark_rsa_pss(3072) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-PSS-3072: {}", e),
    }
    
    match benchmark_rsa_pss(4096) {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking RSA-PSS-4096: {}", e),
    }
    
    // Ed25519
    match benchmark_ed25519() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking Ed25519: {}", e),
    }
    
    // Post-quantum algorithms
    println!("\n=== Post-Quantum Cryptography Benchmarks ===");
    
    // KEMs
    println!("\n--- Key Encapsulation Mechanisms (KEM) ---");
    let kem_algs = ["Kyber512", "Kyber768", "Kyber1024"];
    for alg in kem_algs.iter() {
        match benchmark_pq_kem(alg) {
            Ok(result) => results.push(result),
            Err(e) => println!("Error benchmarking {}: {}", alg, e),
        }
    }
    
    // Signatures
    println!("\n--- Digital Signature Algorithms ---");
    let sig_algs = [
        "Dilithium2", 
        "Dilithium3", 
        "Dilithium5",
        "Falcon-512", 
        "Falcon-1024",
        "SPHINCS+-SHA2-128f-simple",
        "SPHINCS+-SHA2-256f-simple",
        "SPHINCS+-SHAKE-128f-simple"
    ];
    
    for alg in sig_algs.iter() {
        match benchmark_pq_sig(alg) {
            Ok(result) => results.push(result),
            Err(e) => println!("Error benchmarking {}: {}", alg, e),
        }
    }
    
    // Export results
    if !results.is_empty() {
        match export_results(&results) {
            Ok(filename) => println!("Results successfully exported to {}", filename),
            Err(e) => println!("Error exporting results: {}", e),
        }
    } else {
        println!("\nNo benchmarks completed successfully.");
    }
    
    Ok(())
}

// Benchmark RSA PSS (Signature)
fn benchmark_rsa_pss(key_size: usize) -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = format!("RSA-PSS-{}", key_size);
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    let mut public_key_size = 0;
    let mut private_key_size = 0;
    let mut signature_size = 0;
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let private_key = RsaPrivateKey::new(&mut OsRng, key_size)?;
        let public_key = RsaPublicKey::from(&private_key);
        keygen_times.push(start.elapsed());
        
        // Get key sizes
        let private_der = private_key.to_pkcs8_der()?;
        let public_der = public_key.to_public_key_der()?;
        private_key_size = private_der.as_bytes().len();
        public_key_size = public_der.as_bytes().len();
        
        // Create signing and verifying keys using the PSS module
        let signing_key = BlindedSigningKey::<Sha256>::new(private_key);
        let verifying_key = signing_key.verifying_key();
        
        // Sign the message
        let start = Instant::now();
        let signature = signing_key.sign_with_rng(&mut OsRng, MESSAGE);
        sign_times.push(start.elapsed());
        
        signature_size = signature.to_bytes().len();
        
        // Verify the signature using the aliased Verifier trait
        let start = Instant::now();
        verifying_key.verify(MESSAGE, &signature)?;
        verify_times.push(start.elapsed());
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.clone(),
        algorithm_type: "Classical".to_string(),
        subtype: "Signature".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: Some(sign_avg),
        sign_std: Some(sign_std),
        verify_avg: Some(verify_avg),
        verify_std: Some(verify_std),
        encrypt_avg: None,
        encrypt_std: None,
        decrypt_avg: None,
        decrypt_std: None,
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: Some(signature_size),
        ciphertext_size: None,
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", sign_avg, sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", verify_avg, verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    
    Ok(result)
}

// Benchmark ECDH P-256
fn benchmark_ecdh_p256() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ECDH-P256";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut exchange_times = Vec::with_capacity(NUM_RUNS);
    
    // For key size calculation
    let secret_alice = P256EphemeralSecret::random(&mut OsRng);
    let public_alice = secret_alice.public_key();
    let public_key_size = public_alice.to_sec1_bytes().len();
    let private_key_size = 32; // P-256 private key is 32 bytes
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation for Alice
        let start = Instant::now();
        let secret_alice = P256EphemeralSecret::random(&mut OsRng);
        let public_alice = secret_alice.public_key();
        let keygen_time_alice = start.elapsed();
        
        // Key generation for Bob
        let start = Instant::now();
        let secret_bob = P256EphemeralSecret::random(&mut OsRng);
        let public_bob = secret_bob.public_key();
        let keygen_time_bob = start.elapsed();
        
        // Average of both keygen times
        keygen_times.push((keygen_time_alice + keygen_time_bob) / 2);
        
        // Key exchange (Alice)
        let start = Instant::now();
        let shared_alice = secret_alice.diffie_hellman(&public_bob);
        let exchange_time_alice = start.elapsed();
        
        // Key exchange (Bob)
        let start = Instant::now();
        let shared_bob = secret_bob.diffie_hellman(&public_alice);
        let exchange_time_bob = start.elapsed();
        
        // Average of both exchange times
        exchange_times.push((exchange_time_alice + exchange_time_bob) / 2);
        
        // Verify the shared keys match
        assert_eq!(shared_alice.raw_secret_bytes(), shared_bob.raw_secret_bytes(), "ECDH key exchange failed!");
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let exchange_avg = mean_duration(&exchange_times);
    let exchange_std = std_dev_duration(&exchange_times, exchange_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Classical".to_string(),
        subtype: "KEM".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: None,
        sign_std: None,
        verify_avg: None,
        verify_std: None,
        encrypt_avg: Some(exchange_avg), // Using exchange as encrypt equivalent
        encrypt_std: Some(exchange_std),
        decrypt_avg: None, // No separate decrypt step in key exchange
        decrypt_std: None,
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: None,
        ciphertext_size: None,
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Key Exchange:   {:.6}s ± {:.6}s", exchange_avg, exchange_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Shared Secret:  32 bytes");
    
    Ok(result)
}

// Benchmark ECDH P-384
fn benchmark_ecdh_p384() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ECDH-P384";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut exchange_times = Vec::with_capacity(NUM_RUNS);
    
    // For key size calculation
    let secret_alice = P384EphemeralSecret::random(&mut OsRng);
    let public_alice = secret_alice.public_key();
    let public_key_size = public_alice.to_sec1_bytes().len();
    let private_key_size = 48; // P-384 private key is 48 bytes
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation for Alice
        let start = Instant::now();
        let secret_alice = P384EphemeralSecret::random(&mut OsRng);
        let public_alice = secret_alice.public_key();
        let keygen_time_alice = start.elapsed();
        
        // Key generation for Bob
        let start = Instant::now();
        let secret_bob = P384EphemeralSecret::random(&mut OsRng);
        let public_bob = secret_bob.public_key();
        let keygen_time_bob = start.elapsed();
        
        // Average of both keygen times
        keygen_times.push((keygen_time_alice + keygen_time_bob) / 2);
        
        // Key exchange (Alice)
        let start = Instant::now();
        let shared_alice = secret_alice.diffie_hellman(&public_bob);
        let exchange_time_alice = start.elapsed();
        
        // Key exchange (Bob)
        let start = Instant::now();
        let shared_bob = secret_bob.diffie_hellman(&public_alice);
        let exchange_time_bob = start.elapsed();
        
        // Average of both exchange times
        exchange_times.push((exchange_time_alice + exchange_time_bob) / 2);
        
        // Verify the shared keys match
        assert_eq!(shared_alice.raw_secret_bytes(), shared_bob.raw_secret_bytes(), "ECDH key exchange failed!");
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let exchange_avg = mean_duration(&exchange_times);
    let exchange_std = std_dev_duration(&exchange_times, exchange_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Classical".to_string(),
        subtype: "KEM".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: None,
        sign_std: None,
        verify_avg: None,
        verify_std: None,
        encrypt_avg: Some(exchange_avg), // Using exchange as encrypt equivalent
        encrypt_std: Some(exchange_std),
        decrypt_avg: None, // No separate decrypt step in key exchange
        decrypt_std: None,
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: None,
        ciphertext_size: None,
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Key Exchange:   {:.6}s ± {:.6}s", exchange_avg, exchange_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Shared Secret:  48 bytes");
    
    Ok(result)
}

// Benchmark Ed25519 Signatures
fn benchmark_ed25519() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "Ed25519";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    let mut signature_size = 0;
    
    // Key sizes are fixed for Ed25519
    let public_key_size = 32; // 32 bytes for Ed25519 public key
    let private_key_size = 32; // 32 bytes for Ed25519 private key
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let secret_bytes = rand::random::<[u8; 32]>();
        let signing_key = Ed25519SigningKey::from_bytes(&secret_bytes);
        let verifying_key = Ed25519VerifyingKey::from(&signing_key);
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = signing_key.sign(MESSAGE);
        sign_times.push(start.elapsed());
        
        signature_size = signature.to_bytes().len();
        
        // Verification
        let start = Instant::now();
        verifying_key.verify(MESSAGE, &signature)?;
        verify_times.push(start.elapsed());
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Classical".to_string(),
        subtype: "Signature".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: Some(sign_avg),
        sign_std: Some(sign_std),
        verify_avg: Some(verify_avg),
        verify_std: Some(verify_std),
        encrypt_avg: None,
        encrypt_std: None,
        decrypt_avg: None,
        decrypt_std: None,
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: Some(signature_size),
        ciphertext_size: None,
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", sign_avg, sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", verify_avg, verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    
    Ok(result)
}

// Benchmark Post-Quantum KEM
fn benchmark_pq_kem(kem_name: &str) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("\nBenchmarking KEM: {}", kem_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut encap_times = Vec::with_capacity(NUM_RUNS);
    let mut decap_times = Vec::with_capacity(NUM_RUNS);
    
    let kem_algorithm = match kem_name {
        "Kyber512" => kem::Algorithm::Kyber512,
        "Kyber768" => kem::Algorithm::Kyber768,
        "Kyber1024" => kem::Algorithm::Kyber1024,
        _ => return Err(Box::new(std::io::Error::new(std::io::ErrorKind::Other, 
                                                format!("Algorithm not supported: {}", kem_name)))),
    };
    let kem = match kem::Kem::new(kem_algorithm) {
        Ok(k) => k,
        Err(e) => {
            println!("Error initializing {}: {}", kem_name, e);
            return Err(Box::new(std::io::Error::new(std::io::ErrorKind::Other, 
                                                 format!("Algorithm not supported: {}", kem_name))));
        }
    };
    
    let (public_key, secret_key) = oqs_err_to_io_err(kem.keypair())?;
    let public_key_size = public_key.len();
    let private_key_size = secret_key.len();
    
    let (ciphertext, _) = oqs_err_to_io_err(kem.encapsulate(&public_key))?;
    let ciphertext_size = ciphertext.len();
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Initialize KEM
        let kem = oqs_err_to_io_err(kem::Kem::new(kem_algorithm))?;
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = oqs_err_to_io_err(kem.keypair())?;
        keygen_times.push(start.elapsed());
        
        // Encapsulation
        let start = Instant::now();
        let (ciphertext, shared_secret_enc) = oqs_err_to_io_err(kem.encapsulate(&public_key))?;
        encap_times.push(start.elapsed());
        
        // Decapsulation
        let start = Instant::now();
        let shared_secret_dec = oqs_err_to_io_err(kem.decapsulate(&secret_key, &ciphertext))?;
        decap_times.push(start.elapsed());
        
        // Verify correctness
        assert_eq!(shared_secret_enc, shared_secret_dec, "{} decapsulation failed!", kem_name);
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let encrypt_avg = mean_duration(&encap_times);
    let encrypt_std = std_dev_duration(&encap_times, encrypt_avg);
    let decrypt_avg = mean_duration(&decap_times);
    let decrypt_std = std_dev_duration(&decap_times, decrypt_avg);
    
    let result = BenchmarkResult {
        algorithm: kem_name.to_string(),
        algorithm_type: "Post-Quantum".to_string(),
        subtype: "KEM".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: None,
        sign_std: None,
        verify_avg: None,
        verify_std: None,
        encrypt_avg: Some(encrypt_avg),
        encrypt_std: Some(encrypt_std),
        decrypt_avg: Some(decrypt_avg),
        decrypt_std: Some(decrypt_std),
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: None,
        ciphertext_size: Some(ciphertext_size),
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", kem_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", encrypt_avg, encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", decrypt_avg, decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    
    Ok(result)
}

// Benchmark Post-Quantum Signatures
fn benchmark_pq_sig(sig_name: &str) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("\nBenchmarking Signature: {}", sig_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    let sig_algorithm = match sig_name {
        "Dilithium2" => sig::Algorithm::Dilithium2,
        "Dilithium3" => sig::Algorithm::Dilithium3,
        "Dilithium5" => sig::Algorithm::Dilithium5,
        "Falcon-512" => sig::Algorithm::Falcon512,
        "Falcon-1024" => sig::Algorithm::Falcon1024,
        "SPHINCS+-SHA2-128f-simple" => sig::Algorithm::SphincsShake128fSimple,
        "SPHINCS+-SHA2-256f-simple" => sig::Algorithm::SphincsSha2256fSimple,
        "SPHINCS+-SHAKE-128f-simple" => sig::Algorithm::SphincsShake128fSimple,
        _ => return Err(Box::new(std::io::Error::new(std::io::ErrorKind::Other, 
                                                format!("Algorithm not supported: {}", sig_name)))),
    };
    let sig = match sig::Sig::new(sig_algorithm) {
        Ok(s) => s,
        Err(e) => {
            println!("Error initializing {}: {}", sig_name, e);
            return Err(Box::new(std::io::Error::new(std::io::ErrorKind::Other, 
                                                 format!("Algorithm not supported: {}", sig_name))));
        }
    };
    
    let (public_key, secret_key) = oqs_err_to_io_err(sig.keypair())?;
    let public_key_size = public_key.len();
    let private_key_size = secret_key.len();
    
    let signature = oqs_err_to_io_err(sig.sign(MESSAGE, &secret_key))?;
    let signature_size = signature.len();
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Initialize signature scheme
        let sig = oqs_err_to_io_err(sig::Sig::new(sig_algorithm))?;
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = oqs_err_to_io_err(sig.keypair())?;
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = oqs_err_to_io_err(sig.sign(MESSAGE, &secret_key))?;
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = oqs_err_to_io_err(sig.verify(MESSAGE, &signature, &public_key))?;
        verify_times.push(start.elapsed());
        
    }
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: sig_name.to_string(),
        algorithm_type: "Post-Quantum".to_string(),
        subtype: "Signature".to_string(),
        keygen_avg: Some(keygen_avg),
        keygen_std: Some(keygen_std),
        sign_avg: Some(sign_avg),
        sign_std: Some(sign_std),
        verify_avg: Some(verify_avg),
        verify_std: Some(verify_std),
        encrypt_avg: None,
        encrypt_std: None,
        decrypt_avg: None,
        decrypt_std: None,
        public_key_size: Some(public_key_size),
        private_key_size: Some(private_key_size),
        signature_size: Some(signature_size),
        ciphertext_size: None,
        ciphertext_overhead: None,
    };
    
    println!("  Results for {}:", sig_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", sign_avg, sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", verify_avg, verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    
    Ok(result)

}
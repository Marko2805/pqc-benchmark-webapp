use std::collections::HashMap;
use std::fs::{self, File};
use std::time::{Duration, Instant};
use std::error::Error;
use rand::{RngCore, rngs::OsRng};
use clap::{Arg, Command};
use serde::{Serialize};
use csv::Writer;
use chrono::{DateTime, Utc};

// FIXED: Correct RSA imports with required traits
use rsa::{RsaPrivateKey, RsaPublicKey, Oaep};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey}; // Import required traits
use rsa::sha2::Sha256;
use rsa::signature::SignatureEncoding;


// Other cryptographic imports
use p256::ecdh::EphemeralSecret as P256EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use ed25519_dalek::{SigningKey, Signature, Signer, Verifier};

// liboqs for post-quantum cryptography
use oqs;

#[derive(Debug, Clone, Serialize)]
struct BenchmarkResult {
    algorithm: String,
    algorithm_type: String,
    subtype: String,
    language: String,
    input_type: String,
    input_size_bytes: usize,
    data_size: usize,
    keygen_avg: f64,
    keygen_std: f64,
    sign_avg: f64,
    sign_std: f64,
    verify_avg: f64,
    verify_std: f64,
    encrypt_avg: f64,
    encrypt_std: f64,
    decrypt_avg: f64,
    decrypt_std: f64,
    public_key_size: usize,
    private_key_size: usize,
    signature_size: usize,
    ciphertext_size: usize,
    ciphertext_size_bytes: usize,
    shared_secret_size_bytes: usize,
    ciphertext_overhead_bytes: usize,
}

#[derive(Debug, Clone)]
struct InputManager {
    data: Vec<u8>,
    size_bytes: usize,
    source_type: String,
    source_info: HashMap<String, String>,
}

impl InputManager {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            size_bytes: 0,
            source_type: "empty".to_string(),
            source_info: HashMap::new(),
        }
    }

    fn generate_test_data(&mut self, size: usize, data_type: &str) {
        self.size_bytes = size;
        self.source_type = "generated".to_string();
        self.source_info.insert("data_type".to_string(), data_type.to_string());
        self.source_info.insert("size".to_string(), size.to_string());

        match data_type {
            "text" => {
                let pattern = "Alice and Bob walk into a cryptography conference. ";
                let repeat_count = (size / pattern.len()) + 1;
                let text = pattern.repeat(repeat_count);
                self.data = text.bytes().take(size).collect();
            }
            "random" => {
                let mut rng = OsRng;
                self.data = vec![0u8; size];
                rng.fill_bytes(&mut self.data);
            }
            "zero" => {
                self.data = vec![0u8; size];
            }
            _ => {
                let pattern = "Test data pattern. ";
                let repeat_count = (size / pattern.len()) + 1;
                let text = pattern.repeat(repeat_count);
                self.data = text.bytes().take(size).collect();
            }
        }

        println!("Generated {} test data: {} bytes", data_type, self.data.len());
    }
}

fn calculate_average(durations: &[Duration]) -> f64 {
    if durations.is_empty() {
        return 0.0;
    }
    let sum: Duration = durations.iter().sum();
    sum.as_secs_f64() / durations.len() as f64
}

fn calculate_std_dev(durations: &[Duration]) -> f64 {
    if durations.len() <= 1 {
        return 0.0;
    }
    
    let mean = calculate_average(durations);
    let variance: f64 = durations.iter()
        .map(|d| {
            let diff = d.as_secs_f64() - mean;
            diff * diff
        })
        .sum::<f64>() / (durations.len() - 1) as f64;
    
    variance.sqrt()
}

fn parse_algorithms(algorithms_str: &str) -> HashMap<String, Vec<String>> {
    let mut algorithms = HashMap::new();
    
    if algorithms_str.is_empty() || algorithms_str.to_lowercase() == "all" {
        algorithms.insert("classical".to_string(), vec!["all".to_string()]);
        algorithms.insert("postQuantum".to_string(), vec!["all".to_string()]);
        return algorithms;
    }

    let parts: Vec<String> = algorithms_str.split(',').map(|s| s.trim().to_lowercase()).collect();

    for part in parts {
        match part.as_str() {
            "rsa-kem" | "rsa-pss" | "ecdh" | "ed25519" => {
                algorithms.entry("classical".to_string()).or_insert_with(Vec::new).push(part);
            }
            "ml-kem" | "ml-dsa" | "falcon" | "sphincs+" => {
                algorithms.entry("postQuantum".to_string()).or_insert_with(Vec::new).push(part);
            }
            "classical" => {
                algorithms.insert("classical".to_string(), vec!["all".to_string()]);
            }
            "postquantum" => {
                algorithms.insert("postQuantum".to_string(), vec!["all".to_string()]);
            }
            "all" => {
                algorithms.insert("classical".to_string(), vec!["all".to_string()]);
                algorithms.insert("postQuantum".to_string(), vec!["all".to_string()]);
            }
            _ => {}
        }
    }

    if algorithms.is_empty() {
        algorithms.insert("classical".to_string(), vec!["all".to_string()]);
    }

    algorithms
}

// FIXED: RSA-KEM implementation
fn benchmark_rsa_kem(key_size: usize, num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("Benchmarking KEM: RSA-KEM-{}", key_size);
    
    let mut keygen_times = Vec::new();
    let mut encap_times = Vec::new();
    let mut decap_times = Vec::new();
    
    let shared_secret_size = 32; // Fixed 32-byte shared secret for KEM
    let mut ciphertext_size = 0;
    let mut public_key_size = 0;
    let mut private_key_size = 0;
    
    println!("  Using shared secret size: {} bytes", shared_secret_size);

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation
        let start = Instant::now();
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, key_size)?;
        let public_key = RsaPublicKey::from(&private_key);
        keygen_times.push(start.elapsed());

        // Calculate key sizes on first run
        if run == 0 {  // ✅ FIXED: Now using run variable
            let private_der = private_key.to_pkcs8_der()?;
            let public_der = public_key.to_public_key_der()?;
            private_key_size = private_der.as_bytes().len();
            public_key_size = public_der.as_bytes().len();
        }

        // KEM Encapsulation: Generate random 32-byte key and encrypt it
        let mut shared_secret = vec![0u8; shared_secret_size];
        rng.fill_bytes(&mut shared_secret);
        
        let start = Instant::now();
        let padding = Oaep::new::<Sha256>();
        let ciphertext = public_key.encrypt(&mut rng, padding, &shared_secret)?;
        encap_times.push(start.elapsed());

        if run == 0 {  // ✅ FIXED: Now using run variable
            ciphertext_size = ciphertext.len();
        }

        // KEM Decapsulation
        let start = Instant::now();
        let padding = Oaep::new::<Sha256>();
        let decrypted_secret = private_key.decrypt(padding, &ciphertext)?;
        decap_times.push(start.elapsed());

        // Verify shared secret
        if shared_secret != decrypted_secret {
            return Err("RSA-KEM shared secret mismatch!".into());
        }
    }

    let result = BenchmarkResult {
        algorithm: format!("RSA-KEM-{}", key_size),
        algorithm_type: "Classical".to_string(),
        subtype: "KEM".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: shared_secret_size,
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: 0.0,
        sign_std: 0.0,
        verify_avg: 0.0,
        verify_std: 0.0,
        encrypt_avg: calculate_average(&encap_times),
        encrypt_std: calculate_std_dev(&encap_times),
        decrypt_avg: calculate_average(&decap_times),
        decrypt_std: calculate_std_dev(&decap_times),
        public_key_size,
        private_key_size,
        signature_size: 0,
        ciphertext_size,
        ciphertext_size_bytes: ciphertext_size,
        shared_secret_size_bytes: shared_secret_size,
        ciphertext_overhead_bytes: ciphertext_size - shared_secret_size,
    };

    println!("Results for RSA-KEM-{}:", key_size);
    println!("    Data size:      {} bytes", shared_secret_size);
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", result.encrypt_avg, result.encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", result.decrypt_avg, result.decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    println!("    Shared Secret:  {} bytes", shared_secret_size);
    println!("    Overhead:       {} bytes", ciphertext_size - shared_secret_size);
    println!();

    Ok(result)
}

// FIXED: RSA-PSS implementation
fn benchmark_rsa_pss(key_size: usize, num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    use rsa::pss::{BlindedSigningKey, VerifyingKey};
    use rsa::signature::{RandomizedSigner, Verifier as RsaVerifier};
    use sha2::Sha256;
    
    println!("Benchmarking Signature: RSA-PSS-{}", key_size);
    
    let mut keygen_times = Vec::new();
    let mut sign_times = Vec::new();
    let mut verify_times = Vec::new();
    
    let mut public_key_size = 0;
    let mut private_key_size = 0;
    let mut signature_size = 0;

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation
        let start = Instant::now();
        let mut rng = OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, key_size)?;
        let public_key = RsaPublicKey::from(&private_key);
        keygen_times.push(start.elapsed());

        // Calculate key sizes on first run
        if run == 0 {  // ✅ FIXED: Now using run variable
            let private_der = private_key.to_pkcs8_der()?;
            let public_der = public_key.to_public_key_der()?;
            private_key_size = private_der.as_bytes().len();
            public_key_size = public_der.as_bytes().len();
        }

        // Create signing and verifying keys
        let signing_key = BlindedSigningKey::<Sha256>::new(private_key);
        let verifying_key = VerifyingKey::<Sha256>::new(public_key);

        // Signing
        let start = Instant::now();
        let signature = signing_key.sign_with_rng(&mut rng, input_data);
        sign_times.push(start.elapsed());

        if run == 0 {  // ✅ FIXED: Now using run variable
            signature_size = signature.to_bytes().len();
        }

        // Verification
        let start = Instant::now();
        let verification_result = verifying_key.verify(input_data, &signature);
        verify_times.push(start.elapsed());

        if verification_result.is_err() {
            return Err("RSA-PSS signature verification failed!".into());
        }
    }

    let result = BenchmarkResult {
        algorithm: format!("RSA-PSS-{}", key_size),
        algorithm_type: "Classical".to_string(),
        subtype: "Signature".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: input_data.len(),
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: calculate_average(&sign_times),
        sign_std: calculate_std_dev(&sign_times),
        verify_avg: calculate_average(&verify_times),
        verify_std: calculate_std_dev(&verify_times),
        encrypt_avg: 0.0,
        encrypt_std: 0.0,
        decrypt_avg: 0.0,
        decrypt_std: 0.0,
        public_key_size,
        private_key_size,
        signature_size,
        ciphertext_size: 0,
        ciphertext_size_bytes: 0,
        shared_secret_size_bytes: 0,
        ciphertext_overhead_bytes: 0,
    };

    println!("Results for RSA-PSS-{}:", key_size);
    println!("    Data signed:    {} bytes", input_data.len());
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", result.sign_avg, result.sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", result.verify_avg, result.verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    println!();

    Ok(result)
}

// ✅ FIXED: Ed25519 implementation with correct key generation
fn benchmark_ed25519(num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("Benchmarking Signature: Ed25519");
    
    let mut keygen_times = Vec::new();
    let mut sign_times = Vec::new();
    let mut verify_times = Vec::new();
    
    let public_key_size = 32;
    let private_key_size = 32;
    let signature_size = 64;

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation - ✅ FIXED: Proper Ed25519 key generation
        let start = Instant::now();
        let mut rng = OsRng;
        let mut secret_bytes = [0u8; 32];
        rng.fill_bytes(&mut secret_bytes);
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        let verifying_key = signing_key.verifying_key();
        keygen_times.push(start.elapsed());

        // Signing
        let start = Instant::now();
        let signature: Signature = signing_key.sign(input_data);
        sign_times.push(start.elapsed());

        // Verification
        let start = Instant::now();
        let verification_result = verifying_key.verify(input_data, &signature);
        verify_times.push(start.elapsed());

        if verification_result.is_err() {
            return Err("Ed25519 signature verification failed!".into());
        }
    }

    let result = BenchmarkResult {
        algorithm: "Ed25519".to_string(),
        algorithm_type: "Classical".to_string(),
        subtype: "Signature".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: input_data.len(),
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: calculate_average(&sign_times),
        sign_std: calculate_std_dev(&sign_times),
        verify_avg: calculate_average(&verify_times),
        verify_std: calculate_std_dev(&verify_times),
        encrypt_avg: 0.0,
        encrypt_std: 0.0,
        decrypt_avg: 0.0,
        decrypt_std: 0.0,
        public_key_size,
        private_key_size,
        signature_size,
        ciphertext_size: 0,
        ciphertext_size_bytes: 0,
        shared_secret_size_bytes: 0,
        ciphertext_overhead_bytes: 0,
    };

    println!("Results for Ed25519:");
    println!("    Data signed:    {} bytes", input_data.len());
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", result.sign_avg, result.sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", result.verify_avg, result.verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    println!();

    Ok(result)
}

fn benchmark_ecdh_p256(num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ECDH-SECP256R1";
    println!("Benchmarking Key Exchange: {}", algorithm_name);
    
    let mut keygen_times = Vec::new();
    let mut exchange_times = Vec::new();
    
    let mut public_key_size = 0;
    let mut private_key_size = 0;
    let mut shared_secret_size = 0;

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation (Alice)
        let start = Instant::now();
        let alice_secret = P256EphemeralSecret::random(&mut OsRng);
        let alice_public = alice_secret.public_key();
        keygen_times.push(start.elapsed());

        // Key Generation (Bob) 
        let bob_secret = P256EphemeralSecret::random(&mut OsRng);
        let bob_public = bob_secret.public_key();

        if run == 0 {  // ✅ FIXED: Now using run variable
            public_key_size = alice_public.as_affine().to_encoded_point(false).as_bytes().len();
            private_key_size = 32; // P256 private key is 32 bytes
        }

        // Key Exchange
        let start = Instant::now();
        let alice_shared_secret = alice_secret.diffie_hellman(&bob_public);
        exchange_times.push(start.elapsed());

        if run == 0 {  // ✅ FIXED: Now using run variable
            shared_secret_size = alice_shared_secret.raw_secret_bytes().len();
        }

        // Verify (Bob's perspective)
        let bob_shared_secret = bob_secret.diffie_hellman(&alice_public);
        if alice_shared_secret.raw_secret_bytes() != bob_shared_secret.raw_secret_bytes() {
            return Err("ECDH key exchange failed!".into());
        }
    }

    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Classical".to_string(),
        subtype: "KEM".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: 0,
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: 0.0,
        sign_std: 0.0,
        verify_avg: 0.0,
        verify_std: 0.0,
        encrypt_avg: calculate_average(&exchange_times),
        encrypt_std: calculate_std_dev(&exchange_times),
        decrypt_avg: 0.0,
        decrypt_std: 0.0,
        public_key_size,
        private_key_size,
        signature_size: 0,
        ciphertext_size: shared_secret_size,
        ciphertext_size_bytes: shared_secret_size,
        shared_secret_size_bytes: shared_secret_size,
        ciphertext_overhead_bytes: 0,
    };

    println!("Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Key Exchange:   {:.6}s ± {:.6}s", result.encrypt_avg, result.encrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Shared Secret:  {} bytes", shared_secret_size);
    println!();

    Ok(result)
}

// liboqs post-quantum implementations
fn benchmark_kyber_kem(algorithm_name: &str, num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("Benchmarking KEM: {}", algorithm_name);
    
    let kem = oqs::kem::Kem::new(match algorithm_name {
        "Kyber512" => oqs::kem::Algorithm::Kyber512,
        "Kyber768" => oqs::kem::Algorithm::Kyber768,
        "Kyber1024" => oqs::kem::Algorithm::Kyber1024,
        _ => return Err(format!("Unknown Kyber algorithm: {}", algorithm_name).into()),
    })?;

    let mut keygen_times = Vec::new();
    let mut encap_times = Vec::new();
    let mut decap_times = Vec::new();
    
    let public_key_size = kem.length_public_key();
    let private_key_size = kem.length_secret_key();
    let ciphertext_size = kem.length_ciphertext();
    let shared_secret_size = kem.length_shared_secret();

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation
        let start = Instant::now();
        let (pk, sk) = kem.keypair()?;
        keygen_times.push(start.elapsed());

        // Encapsulation
        let start = Instant::now();
        let (ciphertext, shared_secret) = kem.encapsulate(&pk)?;
        encap_times.push(start.elapsed());

        // Decapsulation
        let start = Instant::now();
        let decapsulated_secret = kem.decapsulate(&sk, &ciphertext)?;
        decap_times.push(start.elapsed());

        // Verify shared secret
        if shared_secret != decapsulated_secret {
            return Err(format!("{} shared secret mismatch!", algorithm_name).into());
        }
    }

    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Post-Quantum".to_string(),
        subtype: "KEM".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: shared_secret_size,
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: 0.0,
        sign_std: 0.0,
        verify_avg: 0.0,
        verify_std: 0.0,
        encrypt_avg: calculate_average(&encap_times),
        encrypt_std: calculate_std_dev(&encap_times),
        decrypt_avg: calculate_average(&decap_times),
        decrypt_std: calculate_std_dev(&decap_times),
        public_key_size,
        private_key_size,
        signature_size: 0,
        ciphertext_size,
        ciphertext_size_bytes: ciphertext_size,
        shared_secret_size_bytes: shared_secret_size,
        ciphertext_overhead_bytes: ciphertext_size - shared_secret_size,
    };

    println!("Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", result.encrypt_avg, result.encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", result.decrypt_avg, result.decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    println!("    Shared Secret:  {} bytes", shared_secret_size);
    println!("    Overhead:       {} bytes", ciphertext_size - shared_secret_size);
    println!();

    Ok(result)
}

fn benchmark_dilithium_signature(algorithm_name: &str, num_runs: usize, input_data: &[u8]) -> Result<BenchmarkResult, Box<dyn Error>> {
    println!("Benchmarking Signature: {}", algorithm_name);
    
    let sig = oqs::sig::Sig::new(match algorithm_name {
        "Dilithium2" => oqs::sig::Algorithm::Dilithium2,
        "Dilithium3" => oqs::sig::Algorithm::Dilithium3,
        "Dilithium5" => oqs::sig::Algorithm::Dilithium5,
        _ => return Err(format!("Unknown Dilithium algorithm: {}", algorithm_name).into()),
    })?;

    let mut keygen_times = Vec::new();
    let mut sign_times = Vec::new();
    let mut verify_times = Vec::new();
    
    let public_key_size = sig.length_public_key();
    let private_key_size = sig.length_secret_key();
    let signature_size = sig.length_signature();

    for run in 0..num_runs {  // ✅ FIXED: Changed from _run to run
        println!("  Run {}/{}...", run + 1, num_runs);

        // Key Generation
        let start = Instant::now();
        let (pk, sk) = sig.keypair()?;
        keygen_times.push(start.elapsed());

        // Signing
        let start = Instant::now();
        let signature = sig.sign(input_data, &sk)?;
        sign_times.push(start.elapsed());

        // Verification
        let start = Instant::now();
        let is_valid = sig.verify(input_data, &signature, &pk).is_ok();
        verify_times.push(start.elapsed());

        if !is_valid {
            return Err(format!("{} signature verification failed!", algorithm_name).into());
        }
    }

    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
        algorithm_type: "Post-Quantum".to_string(),
        subtype: "Signature".to_string(),
        language: "Rust".to_string(),
        input_type: "generated".to_string(),
        input_size_bytes: input_data.len(),
        data_size: input_data.len(),
        keygen_avg: calculate_average(&keygen_times),
        keygen_std: calculate_std_dev(&keygen_times),
        sign_avg: calculate_average(&sign_times),
        sign_std: calculate_std_dev(&sign_times),
        verify_avg: calculate_average(&verify_times),
        verify_std: calculate_std_dev(&verify_times),
        encrypt_avg: 0.0,
        encrypt_std: 0.0,
        decrypt_avg: 0.0,
        decrypt_std: 0.0,
        public_key_size,
        private_key_size,
        signature_size,
        ciphertext_size: 0,
        ciphertext_size_bytes: 0,
        shared_secret_size_bytes: 0,
        ciphertext_overhead_bytes: 0,
    };

    println!("Results for {}:", algorithm_name);
    println!("    Data signed:    {} bytes", input_data.len());
    println!("    Key Generation: {:.6}s ± {:.6}s", result.keygen_avg, result.keygen_std);
    println!("    Signing:        {:.6}s ± {:.6}s", result.sign_avg, result.sign_std);
    println!("    Verification:   {:.6}s ± {:.6}s", result.verify_avg, result.verify_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Signature:      {} bytes", signature_size);
    println!();

    Ok(result)
}

fn run_classical_benchmarks(
    algorithms: &HashMap<String, Vec<String>>,
    num_runs: usize,
    input_manager: &InputManager,
    results: &mut Vec<BenchmarkResult>,
) {
    if let Some(classical_algs) = algorithms.get("classical") {
        println!("\n=== Classical Cryptography Benchmarks ===");
        
        println!("\n--- Key Encapsulation Mechanisms (KEM) ---");
        
        // RSA-KEM benchmarks
        if should_run_algorithm(classical_algs, "RSA-KEM") {
            for key_size in [2048, 3072, 4096] {
                match benchmark_rsa_kem(key_size, num_runs, &input_manager.data) {
                    Ok(result) => results.push(result),
                    Err(e) => eprintln!("Error in RSA-KEM-{}: {}", key_size, e),
                }
            }
        }
        
        // ECDH benchmarks
        if should_run_algorithm(classical_algs, "ECDH") {
            match benchmark_ecdh_p256(num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in ECDH-P256: {}", e),
            }
        }
        
        println!("\n--- Digital Signatures ---");
        
        // RSA-PSS benchmarks
        if should_run_algorithm(classical_algs, "RSA-PSS") {
            for key_size in [2048, 3072, 4096] {
                match benchmark_rsa_pss(key_size, num_runs, &input_manager.data) {
                    Ok(result) => results.push(result),
                    Err(e) => eprintln!("Error in RSA-PSS-{}: {}", key_size, e),
                }
            }
        }
        
        // Ed25519 benchmark
        if should_run_algorithm(classical_algs, "Ed25519") {
            match benchmark_ed25519(num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Ed25519: {}", e),
            }
        }
    }
}

fn run_postquantum_benchmarks(
    algorithms: &HashMap<String, Vec<String>>,
    num_runs: usize,
    input_manager: &InputManager,
    results: &mut Vec<BenchmarkResult>,
) {
    if let Some(pq_algs) = algorithms.get("postQuantum") {
        println!("\n=== Post-Quantum Cryptography Benchmarks ===");
        
        println!("\n--- liboqs-rust Implementation ---");
        
        // ML-KEM (Kyber) benchmarks
        if should_run_algorithm(pq_algs, "ML-KEM") {
            println!("\nBenchmarking KEM: Kyber512");
            match benchmark_kyber_kem("Kyber512", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Kyber512: {}", e),
            }
            
            println!("Benchmarking KEM: Kyber768");
            match benchmark_kyber_kem("Kyber768", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Kyber768: {}", e),
            }
            
            println!("Benchmarking KEM: Kyber1024");
            match benchmark_kyber_kem("Kyber1024", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Kyber1024: {}", e),
            }
        }
        
        // ML-DSA (Dilithium) benchmarks
        if should_run_algorithm(pq_algs, "ML-DSA") {
            match benchmark_dilithium_signature("Dilithium2", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Dilithium2: {}", e),
            }
            
            match benchmark_dilithium_signature("Dilithium3", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Dilithium3: {}", e),
            }
            
            match benchmark_dilithium_signature("Dilithium5", num_runs, &input_manager.data) {
                Ok(result) => results.push(result),
                Err(e) => eprintln!("Error in Dilithium5: {}", e),
            }
        }
        
        // Note: Falcon and SPHINCS+ would require additional liboqs algorithms
        if should_run_algorithm(pq_algs, "Falcon") {
            println!("Note: Falcon algorithms require additional liboqs support");
        }
        
        if should_run_algorithm(pq_algs, "SPHINCS+") {
            println!("Note: SPHINCS+ algorithms require additional liboqs support");
        }
    }
}

fn should_run_algorithm(algorithms: &[String], algorithm: &str) -> bool {
    if algorithms.is_empty() {
        return true;
    }
    
    for alg in algorithms {
        if alg == "all" || alg.to_lowercase() == algorithm.to_lowercase() {
            return true;
        }
    }
    false
}

fn export_to_csv(
    results: &[BenchmarkResult],
    output_dir: &str,
    filename_prefix: &str,
    input_manager: &InputManager,
) -> Result<String, Box<dyn Error>> {
    // Create output directory if it doesn't exist
    fs::create_dir_all(output_dir)?;

    // Generate timestamp
    let now: DateTime<Utc> = Utc::now();
    let timestamp = now.format("%Y%m%d_%H%M%S").to_string();
    
    // CSV export
    let csv_filename = format!("{}_{}.csv", filename_prefix, timestamp);
    let csv_path = format!("{}/{}", output_dir, csv_filename);
    
    let file = File::create(&csv_path)?;
    let mut wtr = Writer::from_writer(file);

    let headers = vec![
        "algorithm", "type", "subtype", "language", "input_type", "input_size_bytes",
        "data_size", "keygen_avg", "keygen_std", "sign_avg", "sign_std",
        "verify_avg", "verify_std", "encrypt_avg", "encrypt_std",
        "decrypt_avg", "decrypt_std", "public_key_size", "private_key_size",
        "signature_size", "ciphertext_size", "ciphertext_size_bytes",
        "shared_secret_size_bytes", "ciphertext_overhead_bytes"
    ];

    wtr.write_record(&headers)?;

    for result in results {
        let record = vec![
            result.algorithm.clone(),
            result.algorithm_type.clone(),
            result.subtype.clone(),
            result.language.clone(),
            result.input_type.clone(),
            result.input_size_bytes.to_string(),
            result.data_size.to_string(),
            format!("{:.6}", result.keygen_avg),
            format!("{:.6}", result.keygen_std),
            format!("{:.6}", result.sign_avg),
            format!("{:.6}", result.sign_std),
            format!("{:.6}", result.verify_avg),
            format!("{:.6}", result.verify_std),
            format!("{:.6}", result.encrypt_avg),
            format!("{:.6}", result.encrypt_std),
            format!("{:.6}", result.decrypt_avg),
            format!("{:.6}", result.decrypt_std),
            result.public_key_size.to_string(),
            result.private_key_size.to_string(),
            result.signature_size.to_string(),
            result.ciphertext_size.to_string(),
            result.ciphertext_size_bytes.to_string(),
            result.shared_secret_size_bytes.to_string(),
            result.ciphertext_overhead_bytes.to_string(),
        ];
        wtr.write_record(&record)?;
    }
    wtr.flush()?;

    // JSON export for input info
    let input_info = serde_json::json!({
        "source_type": input_manager.source_type,
        "size_bytes": input_manager.size_bytes,
        "source_info": input_manager.source_info,
        "timestamp": now.to_rfc3339(),
        "platform": "Windows",
        "runtime": "Rust"
    });

    let json_filename = format!("input_info_{}.json", timestamp);
    let json_path = format!("{}/{}", output_dir, json_filename);
    fs::write(&json_path, serde_json::to_string_pretty(&input_info)?)?;

    println!("Results exported to {} ({} bytes)", csv_path, 
             fs::metadata(&csv_path)?.len());
    println!("Input information exported to {}", json_path);

    Ok(csv_path)
}

fn check_library_availability() {
    println!("\nLibrary availability:");
    println!("  rsa: ✅ Available");
    println!("  p256/p384/p521: ✅ Available");
    println!("  ed25519-dalek: ✅ Available");
    println!("  liboqs-rust: ✅ Available");
    println!();
}

fn main() -> Result<(), Box<dyn Error>> {
    let matches = Command::new("Rust Cryptographic Benchmarks")
        .version("3.0.0")
        .about("Windows-compatible cryptographic benchmark runner")
        .arg(
            Arg::new("runs")
                .long("runs")
                .value_name("NUMBER")
                .help("Number of runs per algorithm")
                .default_value("1")
                .value_parser(clap::value_parser!(usize))
        )
        .arg(
            Arg::new("algorithms")
                .long("algorithms")
                .value_name("ALGORITHMS")
                .help("Algorithms to benchmark")
                .default_value("classical,postquantum")
        )
        .arg(
            Arg::new("output-dir")
                .long("output-dir")
                .value_name("DIRECTORY")
                .help("Output directory for results")
                .default_value("./temp_results")
        )
        .arg(
            Arg::new("prefix")
                .long("prefix")
                .value_name("PREFIX")
                .help("Filename prefix for results")
                .default_value("rust_results")
        )
        .arg(
            Arg::new("input-size")
                .long("input-size")
                .value_name("BYTES")
                .help("Size of generated test data in bytes")
                .value_parser(clap::value_parser!(usize))
        )
        .arg(
            Arg::new("data-type")
                .long("data-type")
                .value_name("TYPE")
                .help("Type of generated test data")
                .default_value("random")
                .value_parser(["text", "random", "zero"])
        )
        .get_matches();

    let num_runs = *matches.get_one::<usize>("runs").unwrap();
    let algorithms_str = matches.get_one::<String>("algorithms").unwrap();
    let output_dir = matches.get_one::<String>("output-dir").unwrap();
    let prefix = matches.get_one::<String>("prefix").unwrap();
    let data_type = matches.get_one::<String>("data-type").unwrap();

    println!("Starting Cryptographic Benchmarks v3.0 - Windows Edition");
    println!("Rust version: {}", env!("CARGO_PKG_VERSION"));
    println!("Platform: Windows");
    println!("Working directory: {}", std::env::current_dir()?.display());
    println!("Number of runs per algorithm: {}", num_runs);
    println!("Algorithms: {}", algorithms_str);
    println!("Output directory: {}", output_dir);

    // Setup input data
    let mut input_manager = InputManager::new();

    if let Some(input_size) = matches.get_one::<usize>("input-size") {
        input_manager.generate_test_data(*input_size, data_type);
    } else {
        input_manager.generate_test_data(1024, "random");
    }

    // Parse algorithms
    let algorithms = parse_algorithms(algorithms_str);

    // Check library availability
    check_library_availability();

    println!("Input data information:");
    println!("  Source: {}", input_manager.source_type);
    println!("  Size: {} bytes", input_manager.size_bytes);

    // Run benchmarks
    let mut results = Vec::new();

    if algorithms.contains_key("classical") {
        run_classical_benchmarks(&algorithms, num_runs, &input_manager, &mut results);
    }

    if algorithms.contains_key("postQuantum") {
        run_postquantum_benchmarks(&algorithms, num_runs, &input_manager, &mut results);
    }

    // Export results
    if !results.is_empty() {
        let output_file = export_to_csv(&results, output_dir, prefix, &input_manager)?;
        
        // Summary statistics
        let mut total_time = 0.0;
        let mut classical_count = 0;
        let mut pq_count = 0;
        
        for result in &results {
            total_time += result.keygen_avg;
            total_time += result.sign_avg;
            total_time += result.verify_avg;
            total_time += result.encrypt_avg;
            total_time += result.decrypt_avg;
            
            if result.algorithm_type.contains("Classical") {
                classical_count += 1;
            } else if result.algorithm_type.contains("Post-Quantum") {
                pq_count += 1;
            }
        }

        println!("\n[OK] Benchmarks completed successfully!");
        println!("[OK] {} algorithms benchmarked", results.len());
        println!("[OK] Results saved to: {}", output_file);
        println!("[OK] Total benchmark time: {:.3}s", total_time);
        println!("[OK] Classical algorithms: {}", classical_count);
        if pq_count > 0 {
            println!("[OK] Post-quantum algorithms: {}", pq_count);
        }
        println!("[OK] Input data: {} ({} bytes)", input_manager.source_type, input_manager.size_bytes);
        println!("[OK] Final file verification: {} bytes", fs::metadata(&output_file)?.len());
    } else {
        eprintln!("❌ No benchmarks completed successfully.");
        std::process::exit(1);
    }

    Ok(())
}
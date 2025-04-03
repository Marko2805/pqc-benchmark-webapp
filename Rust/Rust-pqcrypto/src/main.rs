use std::time::{Duration, Instant};
use std::fs::{self, File};
use std::path::Path;
use std::error::Error;
use chrono::Local;
use serde::{Serialize, Deserialize};
use csv::Writer;

// Import the required pqcrypto crates
use pqcrypto_traits::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey, SharedSecret, Ciphertext};
use pqcrypto_traits::sign::{PublicKey as SignPublicKey, SecretKey as SignSecretKey, DetachedSignature};

// Import specific PQ algorithms
use pqcrypto_mlkem::{mlkem512, mlkem768, mlkem1024};
use pqcrypto_mldsa::{mldsa44, mldsa65, mldsa87};
use pqcrypto_falcon::{falcon512, falcon1024};
use pqcrypto_sphincsplus::{sphincssha2128fsimple, sphincssha2256fsimple, sphincsshake128fsimple};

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
    ciphertext_size: Option<usize>
}

fn mean_duration(durations: &[Duration]) -> f64 {
    if durations.is_empty() {
        return 0.0;
    }
    let sum: Duration = durations.iter().sum();
    sum.as_secs_f64() / durations.len() as f64
}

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

fn export_results(results: &[BenchmarkResult]) -> Result<String, Box<dyn Error>> {
    // Create output directory if it doesn't exist
    if !Path::new(OUTPUT_DIR).exists() {
        fs::create_dir_all(OUTPUT_DIR)?;
    }
    
    // Generate timestamp for filename
    let timestamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    let filename = format!("{}/pq_crypto_comparison_{}.csv", OUTPUT_DIR, timestamp);
    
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

fn benchmark_mlkem512() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-KEM-512";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut encap_times = Vec::with_capacity(NUM_RUNS);
    let mut decap_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (pk, sk) = mlkem512::keypair();
        keygen_times.push(start.elapsed());
        
        // Encapsulation
        let start = Instant::now();
        let (ss1, ct) = mlkem512::encapsulate(&pk);
        encap_times.push(start.elapsed());
        
        // Decapsulation
        let start = Instant::now();
        let ss2 = mlkem512::decapsulate(&ct, &sk);
        decap_times.push(start.elapsed());
        
        // Verify shared secrets match
        assert_eq!(ss1.as_bytes(), ss2.as_bytes(), "ML-KEM-512 shared secrets don't match!");
    }
    
    // Calculate key and ciphertext sizes
    let (pk, sk) = mlkem512::keypair();
    let pk_size = pk.as_bytes().len();
    let sk_size = sk.as_bytes().len();
    
    let (_, ct) = mlkem512::encapsulate(&pk);
    let ct_size = ct.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let encrypt_avg = mean_duration(&encap_times);
    let encrypt_std = std_dev_duration(&encap_times, encrypt_avg);
    let decrypt_avg = mean_duration(&decap_times);
    let decrypt_std = std_dev_duration(&decap_times, decrypt_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        public_key_size: Some(pk_size),
        private_key_size: Some(sk_size),
        signature_size: None,
        ciphertext_size: Some(ct_size)
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", encrypt_avg, encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", decrypt_avg, decrypt_std);
    println!("    Public Key:     {} bytes", pk_size);
    println!("    Private Key:    {} bytes", sk_size);
    println!("    Ciphertext:     {} bytes", ct_size);
    
    Ok(result)
}

fn benchmark_mlkem768() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-KEM-768";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut encap_times = Vec::with_capacity(NUM_RUNS);
    let mut decap_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = mlkem768::keypair();
        keygen_times.push(start.elapsed());
        
        // Encapsulation
        let start = Instant::now();
        let (shared_secret1, ciphertext) = mlkem768::encapsulate(&public_key);
        encap_times.push(start.elapsed());
        
        // Decapsulation
        let start = Instant::now();
        let shared_secret2 = mlkem768::decapsulate(&ciphertext, &secret_key);
        decap_times.push(start.elapsed());
        
        // Verify shared secrets match
        assert_eq!(shared_secret1.as_bytes(), shared_secret2.as_bytes(), "ML-KEM-768 shared secrets don't match!");
    }
    
    // Calculate key and ciphertext sizes
    let (pk, sk) = mlkem768::keypair();
    let (_, ct) = mlkem768::encapsulate(&pk);
    
    let public_key_size = pk.as_bytes().len();
    let private_key_size = sk.as_bytes().len();
    let ciphertext_size = ct.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let encrypt_avg = mean_duration(&encap_times);
    let encrypt_std = std_dev_duration(&encap_times, encrypt_avg);
    let decrypt_avg = mean_duration(&decap_times);
    let decrypt_std = std_dev_duration(&decap_times, decrypt_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: Some(ciphertext_size)
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", encrypt_avg, encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", decrypt_avg, decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    
    Ok(result)
}

fn benchmark_mlkem1024() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-KEM-1024";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut encap_times = Vec::with_capacity(NUM_RUNS);
    let mut decap_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = mlkem1024::keypair();
        keygen_times.push(start.elapsed());
        
        // Encapsulation
        let start = Instant::now();
        let (shared_secret1, ciphertext) = mlkem1024::encapsulate(&public_key);
        encap_times.push(start.elapsed());
        
        // Decapsulation
        let start = Instant::now();
        let shared_secret2 = mlkem1024::decapsulate(&ciphertext, &secret_key);
        decap_times.push(start.elapsed());
        
        // Verify shared secrets match
        assert_eq!(shared_secret1.as_bytes(), shared_secret2.as_bytes(), "ML-KEM-1024 shared secrets don't match!");
    }
    
    // Calculate key and ciphertext sizes
    let (pk, sk) = mlkem1024::keypair();
    let (_, ct) = mlkem1024::encapsulate(&pk);
    
    let public_key_size = pk.as_bytes().len();
    let private_key_size = sk.as_bytes().len();
    let ciphertext_size = ct.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let encrypt_avg = mean_duration(&encap_times);
    let encrypt_std = std_dev_duration(&encap_times, encrypt_avg);
    let decrypt_avg = mean_duration(&decap_times);
    let decrypt_std = std_dev_duration(&decap_times, decrypt_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: Some(ciphertext_size)
    };
    
    println!("  Results for {}:", algorithm_name);
    println!("    Key Generation: {:.6}s ± {:.6}s", keygen_avg, keygen_std);
    println!("    Encapsulation:  {:.6}s ± {:.6}s", encrypt_avg, encrypt_std);
    println!("    Decapsulation:  {:.6}s ± {:.6}s", decrypt_avg, decrypt_std);
    println!("    Public Key:     {} bytes", public_key_size);
    println!("    Private Key:    {} bytes", private_key_size);
    println!("    Ciphertext:     {} bytes", ciphertext_size);
    
    Ok(result)
}

fn benchmark_falcon512() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "Falcon-512";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = falcon512::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = falcon512::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = falcon512::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "Falcon-512 signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = falcon512::keypair();
    let signature = falcon512::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_falcon1024() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "Falcon-1024";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = falcon1024::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = falcon1024::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = falcon1024::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "Falcon-1024 signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = falcon1024::keypair();
    let signature = falcon1024::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_sphincssha2128fsimple() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "SPHINCS+-SHA2-128f-simple";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = sphincssha2128fsimple::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = sphincssha2128fsimple::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = sphincssha2128fsimple::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "SPHINCS+-SHA2-128f-simple signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = sphincssha2128fsimple::keypair();
    let signature = sphincssha2128fsimple::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_sphincssha2256fsimple() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "SPHINCS+-SHA2-256f-simple";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = sphincssha2256fsimple::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = sphincssha2256fsimple::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = sphincssha2256fsimple::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "SPHINCS+-SHA2-256f-simple signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = sphincssha2256fsimple::keypair();
    let signature = sphincssha2256fsimple::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_sphincsshake128fsimple() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "SPHINCS+-SHAKE-128f-simple";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = sphincsshake128fsimple::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = sphincsshake128fsimple::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = sphincsshake128fsimple::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "SPHINCS+-SHAKE-128f-simple signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = sphincsshake128fsimple::keypair();
    let signature = sphincsshake128fsimple::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_mldsa44() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-DSA-44";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = mldsa44::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = mldsa44::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = mldsa44::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "ML-DSA-44 signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = mldsa44::keypair();
    let signature = mldsa44::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_mldsa65() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-DSA-65";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = mldsa65::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = mldsa65::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = mldsa65::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "ML-DSA-65 signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = mldsa65::keypair();
    let signature = mldsa65::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn benchmark_mldsa87() -> Result<BenchmarkResult, Box<dyn Error>> {
    let algorithm_name = "ML-DSA-87";
    println!("\nBenchmarking {}...", algorithm_name);
    
    let mut keygen_times = Vec::with_capacity(NUM_RUNS);
    let mut sign_times = Vec::with_capacity(NUM_RUNS);
    let mut verify_times = Vec::with_capacity(NUM_RUNS);
    
    for i in 0..NUM_RUNS {
        println!("  Run {}/{}...", i+1, NUM_RUNS);
        
        // Key generation
        let start = Instant::now();
        let (public_key, secret_key) = mldsa87::keypair();
        keygen_times.push(start.elapsed());
        
        // Signing
        let start = Instant::now();
        let signature = mldsa87::detached_sign(MESSAGE, &secret_key);
        sign_times.push(start.elapsed());
        
        // Verification
        let start = Instant::now();
        let is_valid = mldsa87::verify_detached_signature(&signature, MESSAGE, &public_key);
        verify_times.push(start.elapsed());
        
        // Verify signature is valid
        assert!(is_valid.is_ok(), "ML-DSA-87 signature verification failed!");
    }
    
    // Calculate key and signature sizes
    let (public_key, secret_key) = mldsa87::keypair();
    let signature = mldsa87::detached_sign(MESSAGE, &secret_key);
    
    let public_key_size = public_key.as_bytes().len();
    let private_key_size = secret_key.as_bytes().len();
    let signature_size = signature.as_bytes().len();
    
    // Calculate statistics
    let keygen_avg = mean_duration(&keygen_times);
    let keygen_std = std_dev_duration(&keygen_times, keygen_avg);
    let sign_avg = mean_duration(&sign_times);
    let sign_std = std_dev_duration(&sign_times, sign_avg);
    let verify_avg = mean_duration(&verify_times);
    let verify_std = std_dev_duration(&verify_times, verify_avg);
    
    let result = BenchmarkResult {
        algorithm: algorithm_name.to_string(),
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
        ciphertext_size: None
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

fn main() -> Result<(), Box<dyn Error>> {
    println!("Number of runs per algorithm: {}", NUM_RUNS);

    let mut results = Vec::new();
    
    // ML-KEM
    println!("\n--- Key Encapsulation Mechanisms (KEM) ---");
    println!("\n--- ML-KEM ---");
    
    match benchmark_mlkem512() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-KEM-512: {}", e),
    }
    
    match benchmark_mlkem768() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-KEM-768: {}", e),
    }
    
    match benchmark_mlkem1024() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-KEM-1024: {}", e),
    }
    
    // Signatures
    println!("\n--- Digital Signature Algorithms ---");
    
    // ML-DSA
    println!("\n--- ML-DSA ---");
    match benchmark_mldsa44() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-DSA-44: {}", e),
    }
    
    match benchmark_mldsa65() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-DSA-65: {}", e),
    }
    
    match benchmark_mldsa87() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking ML-DSA-87: {}", e),
    }
    
    // Falcon
    println!("\n--- Falcon ---");
    match benchmark_falcon512() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking Falcon-512: {}", e),
    }
    
    match benchmark_falcon1024() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking Falcon-1024: {}", e),
    }
    
    // SPHINCS+
    println!("\n--- SPHINCS+ ---");
    match benchmark_sphincssha2128fsimple() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking SPHINCS+-SHA2-128f-simple: {}", e),
    }
    
    match benchmark_sphincssha2256fsimple() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking SPHINCS+-SHA2-256f-simple: {}", e),
    }
    
    match benchmark_sphincsshake128fsimple() {
        Ok(result) => results.push(result),
        Err(e) => println!("Error benchmarking SPHINCS+-SHAKE-128f-simple: {}", e),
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
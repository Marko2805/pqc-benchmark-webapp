# 🦀 Rust WebApp Runner - Phase 2b

Unified Rust script for benchmarking classical and post-quantum cryptographic algorithms with custom input support.

## ✅ **Fonctionnalités**

### **🔐 Algorithmes supportés**
- **Classiques** : RSA-KEM (2048/3072/4096), ECDH (P-256/P-384), Ed25519
- **Post-quantiques** : ML-KEM (512/768/1024) via liboqs

### **📁 Support input personnalisé**
- **Fichiers** : PDF, images, documents (jusqu'à 10MB)
- **Texte custom** : Toute chaîne UTF-8
- **Données générées** : text/random/zeros, taille variable

### **📊 Export des résultats**
- **CSV** : Métriques détaillées avec `"language": "rust"`
- **JSON** : Métadonnées d'input complètes

## 🛠️ **Installation**

### **Prérequis système**

#### **1. Rust toolchain**
```bash
# Installer Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# Vérifier l'installation
rustc --version
cargo --version
```

#### **2. Installation par plateforme**

##### **🐧 Linux (Recommandé)**
```bash
# Ubuntu/Debian - Installation complète
sudo apt-get update
sudo apt-get install liboqs-dev libssl-dev pkg-config

# Compiler avec toutes les fonctionnalités
cargo build --release --features all
```

##### **🍎 macOS**
```bash
# Installation via Homebrew
brew install liboqs openssl pkg-config

# Compiler avec liboqs + pqcrypto
cargo build --release --features all
```

##### **🪟 Windows (Simplifié)**
```bash
# Option 1: pqcrypto uniquement (PLUS FACILE)
cargo build --release --no-default-features --features pqcrypto

# Option 2: liboqs (plus complexe, voir section dépannage)
# Nécessite Visual Studio Build Tools + OpenSSL
```

### **🎯 Stratégie recommandée par plateforme**

| Plateforme | Recommandation | Algorithmes |
|------------|----------------|-------------|
| **Linux** | `--features all` | liboqs + pqcrypto (optimal) |
| **macOS** | `--features all` | liboqs + pqcrypto |
| **Windows** | `--features pqcrypto` | pqcrypto uniquement (simple) |

## 🚀 **Utilisation**

### **Interface CLI identique à Python/Go**

```bash
# Aide complète
cargo run --release -- --help

# Benchmark avec fichier custom
cargo run --release -- --runs 50 --input-file ./document.pdf

# Benchmark avec texte custom
cargo run --release -- --runs 50 --input-text "Mon message secret"

# Benchmark avec données générées
cargo run --release -- --runs 100 --input-size 5000 --algorithms classical

# Données aléatoires
cargo run --release -- --runs 50 --input-size 1024 --data-type random

# Tous les algorithmes
cargo run --release -- --runs 20 --algorithms all --input-size 2000
```

### **Exemples d'utilisation**

```bash
# Test rapide algorithmes classiques
cargo run --release -- --runs 10 --algorithms classical --input-size 500

# Benchmark post-quantique
cargo run --release -- --runs 10 --algorithms postquantum --input-size 1000

# Benchmark avec fichier PDF
cargo run --release -- --runs 25 --input-file ./contrat.pdf --algorithms all

# Performance avec grandes données
cargo run --release -- --runs 5 --input-size 10000 --data-type random
```

## 📊 **Sorties générées**

### **CSV unifié**
```csv
algorithm,type,subtype,language,input_type,input_size_bytes,keygen_avg,keygen_std,encrypt_avg,decrypt_avg,public_key_size,private_key_size,ciphertext_size
RSA-KEM-2048,Classical,KEM,rust,generated,500,0.045231,0.012456,0.000234,0.001123,294,1217,256
ECDH-P256,Classical,KEM,rust,generated,500,0.000156,0.000023,0.000145,0.000000,65,32,32
Ed25519,Classical,Signature,rust,generated,500,0.000089,0.000012,0.000067,0.000145,32,32,64
ML-KEM-512,Post-Quantum (liboqs),KEM,rust,generated,500,0.000234,0.000045,0.000156,0.000189,800,1632,768
```

### **JSON métadonnées**
```json
{
  "source_type": "generated",
  "size_bytes": 500,
  "source_info": {
    "data_type": "text",
    "generated_size": "500"
  },
  "timestamp": "2025-08-13T15:30:45Z"
}
```

## 🔧 **Configuration avancée**

### **Features disponibles**
```toml
# Cargo.toml
[features]
default = ["liboqs"]           # liboqs par défaut
liboqs = ["dep:oqs"]          # Support liboqs uniquement  
pqcrypto = ["dep:pqcrypto"]   # Support pqcrypto uniquement
all = ["liboqs", "pqcrypto"]  # Tous les backends
```

### **Compilation optimisée**
```bash
# Release optimisé pour performance
cargo build --release

# Profile personnalisé pour benchmarks
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

## 🐛 **Dépannage**

### **Erreurs communes**

#### **liboqs non trouvé**
```bash
# Vérifier l'installation
pkg-config --modversion liboqs

# Définir le chemin manuellement (si nécessaire)
export PKG_CONFIG_PATH="/usr/local/lib/pkgconfig:$PKG_CONFIG_PATH"
export LD_LIBRARY_PATH="/usr/local/lib:$LD_LIBRARY_PATH"
```

#### **OpenSSL non trouvé**
```bash
# Ubuntu/Debian
sudo apt-get install libssl-dev

# macOS
export OPENSSL_DIR=/usr/local/opt/openssl
export OPENSSL_LIB_DIR=/usr/local/opt/openssl/lib
export OPENSSL_INCLUDE_DIR=/usr/local/opt/openssl/include
```

#### **Compilation lente**
```bash
# Utiliser le cache de compilation
export CARGO_INCREMENTAL=1

# Parallélisme
cargo build --release -j$(nproc)
```

## 📈 **Performance attendue**

### **Algorithmes classiques**
- **RSA-KEM** : ~40-500ms (selon taille clé)
- **ECDH** : ~0.1-1ms (très rapide)
- **Ed25519** : ~0.05-0.1ms (signatures rapides)

### **Algorithmes post-quantiques**
- **ML-KEM-512** : ~0.1-0.3ms (très efficace)
- **ML-KEM-768** : ~0.2-0.5ms
- **ML-KEM-1024** : ~0.3-0.8ms

## 🎯 **Intégration avec la webapp**

Le runner Rust génère le **même format CSV** que Python et Go :

```bash
# Comparaison multi-langage sur le même fichier
python webapp_runner.py --input-file ./test.pdf --runs 50 > python_results.csv
go run webapp_runner.go -input-file ./test.pdf -runs 50 > go_results.csv  
cargo run --release -- --input-file ./test.pdf --runs 50 > rust_results.csv

# → Analyse comparative Python vs Go vs Rust !
```

## 📝 **Prochaines étapes**

- ✅ **Phase 2b terminée** : Rust runner opérationnel
- ⏳ **Phase 3** : Backend Node.js pour orchestrer Python + Go + Rust
- ⏳ **Phase 4** : Frontend React avec interface web

Le runner Rust est maintenant **prêt** pour l'intégration dans l'architecture webapp ! 🚀
# Rust OpenSSL Configuration

## Setup Instructions

1. Create a `.cargo` folder in the root of the Rust folder.

2. Inside the `.cargo` folder, create a `config.toml` file.

3. Add the configuration to `config.toml`:

- Find the path to the OpenSSL root directory.
- Find the path to the `libcrypto.lib` file that is provided by OpenSSL. Usually on windows, it will be `C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD`.
- This configuration is necessary for to Rust find the OpenSSL libraries during compilation.

The following configuration is if :
- OpenSSL root directory is located in`C:/Program Files/OpenSSL-Win64`.
- `libcrypto.lib` is in `C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD`. 
- The [target.x86_64-pc-windows-msvc] section specifies configuration for a specific target platform which is for a 64-bit x86 architecture, Windows operating system and if you use msvc (Microsoft Visual C++ compiler) as a compiler.

```toml
[env]
OPENSSL_ROOT_DIR = "C:/Program Files/OpenSSL-Win64"

[target.x86_64-pc-windows-msvc]
rustflags = [
  "-C", "link-arg=/LIBPATH:C:\\Program Files\\OpenSSL-Win64\\lib\\VC\\x64\\MD"
]
```
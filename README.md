[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=atomic_pwn&theme=gruvbox)](https://github.com/cyclone-github/atomic_pwn/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/atomic_pwn.svg)](https://github.com/cyclone-github/atomic_pwn/issues)
[![License](https://img.shields.io/github/license/cyclone-github/atomic_pwn.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/atomic_pwn.svg)](https://github.com/cyclone-github/atomic_pwn/releases)
[![CI](https://github.com/cyclone-github/atomic_pwn/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/atomic_pwn/actions/workflows/deps-ci.yml)

# atomic_pwn - Atomic Vault Extractor & Decryptor

POC tools written in Go to extract and decrypt Atomic wallet vaults.

**This toolset is proudly the first publicly released Atomic Vault extractor / decryptor.**

atomic_pwn consists of two tools:

- `atomic_extractor` - Extracts encrypted mnemonic seed phrases from Atomic wallet vaults.
- `atomic_decryptor` - Recovers Atomic wallet passwords and decrypts mnemonic seed phrases.

Contact me at https://forum.hashpwn.net/user/cyclone if you need help recovering your Atomic wallet password or seed phrase.

**Note:** atomic_extractor supports hashcat mode 30020 for convenience, but this is a third-party module that is not affiliated with or included in the official hashcat beta or release builds at https://github.com/hashcat/hashcat.

## Installation

Both atomic_extractor and atomic_decryptor can be downloaded as ready-to-use executables or compiled from source code using Go.

### Option 1: Download the latest release (recommended for most users)

Download: https://github.com/cyclone-github/atomic_pwn/releases/latest

### Option 2: Install the latest available version using Go

If you have Go installed, the following commands will automatically download, compile and install both tools.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/atomic_pwn/atomic_extractor@latest
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/atomic_pwn/atomic_decryptor@latest
```

### Option 3: Install the latest development version using Go

If you want the newest features and improvements before they are officially released, use the following commands to download, compile and install both tools directly from the repository's main branch.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/atomic_pwn/atomic_extractor@main
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/atomic_pwn/atomic_decryptor@main
```

### Features:

- Atomic wallet vault extraction
- Encrypted mnemonic seed phrase extraction
- Hashcat mode 30020 output
- Multithreaded CPU password recovery
- Mnemonic seed phrase decryption
- Configurable CPU thread count
- Configurable status update interval
- Wordlist input from file or stdin
- Output to file or stdout
- Linux and Windows executables

### Atomic Vault Location:

| Operating System | Vault Location |
|---|---|
| Linux | `/home/$USER/.config/atomic/Local\ Storage/leveldb/` |
| Mac | `~/Library/Application Support/atomic/Local Storage/leveldb/` |
| Windows | `C:\Users\$USER\AppData\Roaming\atomic\Local Storage\leveldb\` |

### Extractor Example Usage:

```
./atomic_extractor.bin atomic_dir/
 ----------------------------------------------------
|        Cyclone's Atomic Vault Hash Extractor       |
|        Use Atomic Vault Decryptor to decrypt       |
|    https://github.com/cyclone-github/atomic_pwn    |
 ----------------------------------------------------
Encrypted Mnemonic Seed Phrase:
{atomic_salt_ciphertext}
 -----------------------------------------------------
|                hashcat -m 30020 hash                |
 -----------------------------------------------------
$atomic${salt}${ciphertext}
```

### Decryptor Example Usage:

```
./atomic_decryptor.bin -h atomic.txt -w wordlist.txt
 -----------------------------------------------
|       Cyclone's Atomic Vault Decryptor       |
| https://github.com/cyclone-github/atomic_pwn |
 -----------------------------------------------

Vault file:     atomic.txt
Valid Vaults:   1
CPU Threads:    16
Wordlist:       wordlist.txt
2025/01/13 16:49:42 Working...
Hash: {foobar hash}
Password: {password}
Seed Phrase: {decrypted seed phrase}
2025/01/13 16:49:50 Finished
2025/01/13 16:49:50 Decrypted: 1/1 1786145.15 h/s 00h:00m:08s
```

### Usage Examples:

#### atomic_extractor

| Usage | Command Line |
|---|---|
| Extract an Atomic wallet vault | `./atomic_extractor.bin atomic_dir/` |
| Display version information | `./atomic_extractor.bin -version` |
| Display help menu | `./atomic_extractor.bin -help` |

#### atomic_decryptor

General usage:

```bash
./atomic_decryptor.bin -h {atomic_wallet_hash} -w {wordlist} -o {output} -t {cpu threads} -s {print status every nth sec}
```

| Usage | Command Line |
|---|---|
| Decrypt an Atomic wallet vault | `./atomic_decryptor.bin -h atomic.txt -w wordlist.txt` |
| Use 16 CPU threads, save founds and print status every 10 seconds | `./atomic_decryptor.bin -h atomic.txt -w wordlist.txt -o cracked.txt -t 16 -s 10` |
| Pipe a wordlist into atomic_decryptor | `cat wordlist \| ./atomic_decryptor.bin -h atomic.txt` |
| Save output to a file | `./atomic_decryptor.bin -h atomic.txt -w wordlist.txt -o output.txt` |
| Display version information | `./atomic_decryptor.bin -version` |
| Display help menu | `./atomic_decryptor.bin -help` |

### Supported Options:

#### atomic_extractor

| Option | Description |
|---|---|
| atomic_vault_dir | Path to the Atomic wallet vault directory |
| -version | Displays version information |
| -help | Displays help menu |

#### atomic_decryptor

| Flag | Description |
|---|---|
| -h | Input Atomic wallet hash file |
| -w | Input wordlist (defaults to stdin when omitted) |
| -o | Output file (defaults to stdout when omitted) |
| -t | Number of CPU threads |
| -s | Status update interval in seconds |
| -version | Displays version information |
| -help | Displays help menu |

### Compile from source:

If you want the latest features and improvements, you can compile both tools directly from source code.

Requirements:

- Git
- Go (see [atomic_extractor/go.mod](atomic_extractor/go.mod) and [atomic_decryptor/go.mod](atomic_decryptor/go.mod) for the minimum required Go version)

Clone the repository:

```bash
git clone https://github.com/cyclone-github/atomic_pwn.git
cd atomic_pwn
```

Compile atomic_extractor:

```bash
cd atomic_extractor
go build -trimpath -ldflags="-s -w" .
```

Compile atomic_decryptor:

```bash
cd ../atomic_decryptor
go build -trimpath -ldflags="-s -w" .
```

To compile and install either tool to your Go binary directory, run the following command from its respective source directory:

```bash
go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Changelog:

- https://github.com/cyclone-github/atomic_pwn/blob/main/CHANGELOG.md

### Related Projects:

- [phantom_pwn](https://github.com/cyclone-github/phantom_pwn) - Phantom wallet vault extractor and decryptor
- [metamask_pwn](https://github.com/cyclone-github/metamask_pwn) - MetaMask wallet vault extractor and decryptor
- [trustwallet_pwn](https://github.com/cyclone-github/trustwallet_pwn) - Trust Wallet recovery tools
- [solflare_pwn](https://github.com/cyclone-github/solflare_pwn) - Solflare wallet recovery tools
- [guarda_pwn](https://github.com/cyclone-github/guarda_pwn) - Guarda wallet recovery tools
- [wordlist](https://github.com/cyclone-github/wordlist) - Cyclone's wordlist collection

### Credits:

- atomic_pwn was written by cyclone in Go.
- Many thanks to blandyuk for his help with the AES Key and IV implementation: https://github.com/blandyuk

### License:

GNU General Public License v2.0.

See [LICENSE](LICENSE) for licensing information.

If you found atomic_pwn to be helpful, please consider giving this repository a star!

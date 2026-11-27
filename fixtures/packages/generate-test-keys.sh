#!/usr/bin/env bash
#
# generate-test-keys.sh
#
# Generates Ed25519 test key pairs for signing JFX fix packages during development.
# These keys are for TESTING ONLY and must never be used in production.
#
# Usage:
#   chmod +x generate-test-keys.sh
#   ./generate-test-keys.sh
#
# Output:
#   keys/
#   ├── vendor.key          (Ed25519 private key - vendor signing)
#   ├── vendor.pub          (Ed25519 public key - vendor verification)
#   ├── platform.key        (Ed25519 private key - platform signing)
#   ├── platform.pub        (Ed25519 public key - platform verification)
#   └── README.md           (Key usage documentation)
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEYS_DIR="${SCRIPT_DIR}/keys"

echo "============================================"
echo "  justfixit.AI - Test Key Pair Generator"
echo "============================================"
echo ""

# Check for required tools
if ! command -v openssl &> /dev/null; then
    echo "ERROR: openssl is required but not installed."
    echo "Install it with your package manager:"
    echo "  macOS:  brew install openssl"
    echo "  Ubuntu: sudo apt install openssl"
    echo "  Fedora: sudo dnf install openssl"
    exit 1
fi

# Check OpenSSL version supports Ed25519
if ! openssl genpkey -algorithm Ed25519 -out /dev/null 2>/dev/null; then
    echo "ERROR: Your OpenSSL version does not support Ed25519."
    echo "Please upgrade to OpenSSL 1.1.1 or later."
    exit 1
fi

# Create keys directory
if [ -d "${KEYS_DIR}" ]; then
    echo "WARNING: Keys directory already exists at ${KEYS_DIR}"
    read -p "Overwrite existing keys? (y/N): " -n 1 -r
    echo ""
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo "Aborted. Existing keys preserved."
        exit 0
    fi
    rm -rf "${KEYS_DIR}"
fi

mkdir -p "${KEYS_DIR}"
echo "Creating keys directory: ${KEYS_DIR}"
echo ""

# Generate vendor key pair
echo "[1/2] Generating vendor Ed25519 key pair..."
openssl genpkey -algorithm Ed25519 -out "${KEYS_DIR}/vendor.key"
openssl pkey -in "${KEYS_DIR}/vendor.key" -pubout -out "${KEYS_DIR}/vendor.pub"
echo "  Private key: ${KEYS_DIR}/vendor.key"
echo "  Public key:  ${KEYS_DIR}/vendor.pub"
echo ""

# Generate platform key pair
echo "[2/2] Generating platform Ed25519 key pair..."
openssl genpkey -algorithm Ed25519 -out "${KEYS_DIR}/platform.key"
openssl pkey -in "${KEYS_DIR}/platform.key" -pubout -out "${KEYS_DIR}/platform.pub"
echo "  Private key: ${KEYS_DIR}/platform.key"
echo "  Public key:  ${KEYS_DIR}/platform.pub"
echo ""

# Set restrictive permissions on private keys
chmod 600 "${KEYS_DIR}/vendor.key"
chmod 600 "${KEYS_DIR}/platform.key"
chmod 644 "${KEYS_DIR}/vendor.pub"
chmod 644 "${KEYS_DIR}/platform.pub"

# Create README for the keys directory
cat > "${KEYS_DIR}/README.md" << 'KEYSREADME'
# Test Signing Keys

These Ed25519 key pairs are for **TESTING ONLY**. They are used to sign and verify JFX fix packages during development and testing.

## Key Pairs

| File | Purpose | Type |
|------|---------|------|
| `vendor.key` | Sign packages as a vendor (private) | Ed25519 Private Key |
| `vendor.pub` | Verify vendor signatures (public) | Ed25519 Public Key |
| `platform.key` | Sign packages as the platform (private) | Ed25519 Private Key |
| `platform.pub` | Verify platform signatures (public) | Ed25519 Public Key |

## Usage

### Sign a package

```bash
# Generate content hash of the package
HASH=$(openssl dgst -sha256 -binary package.json | openssl base64)

# Sign with vendor key
SIGNATURE=$(echo -n "$HASH" | openssl pkeyutl -sign -inkey keys/vendor.key | openssl base64)

# Sign with platform key
PLATFORM_SIG=$(echo -n "$HASH" | openssl pkeyutl -sign -inkey keys/platform.key | openssl base64)
```

### Verify a signature

```bash
# Verify vendor signature
echo -n "$HASH" | openssl pkeyutl -verify -pubin -inkey keys/vendor.pub -sigfile <(echo -n "$SIGNATURE" | openssl base64 -d)

# Verify platform signature
echo -n "$HASH" | openssl pkeyutl -verify -pubin -inkey keys/platform.pub -sigfile <(echo -n "$PLATFORM_SIG" | openssl base64 -d)
```

## Security Warning

These keys are committed to the repository for testing convenience. **NEVER use these keys in production.** Production keys must be:

- Generated on secure, air-gapped hardware
- Stored in a Hardware Security Module (HSM) or Cloud KMS
- Never committed to version control
- Rotated on a regular schedule
- Protected by multi-party access controls
KEYSREADME

echo "============================================"
echo "  Test keys generated successfully!"
echo "============================================"
echo ""
echo "Files created:"
echo "  ${KEYS_DIR}/vendor.key    (private - keep secret)"
echo "  ${KEYS_DIR}/vendor.pub    (public  - share freely)"
echo "  ${KEYS_DIR}/platform.key  (private - keep secret)"
echo "  ${KEYS_DIR}/platform.pub  (public  - share freely)"
echo "  ${KEYS_DIR}/README.md     (documentation)"
echo ""
echo "REMINDER: These are TEST keys only."
echo "Never use them in production."
echo ""

# Print public key fingerprints for reference
echo "Public Key Fingerprints:"
echo "  Vendor:   $(openssl pkey -pubin -in "${KEYS_DIR}/vendor.pub" -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $2}')"
echo "  Platform: $(openssl pkey -pubin -in "${KEYS_DIR}/platform.pub" -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $2}')"
echo ""

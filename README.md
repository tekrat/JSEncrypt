# JSEncrypt

A variable strength JavaScript encryption system that provides configurable encryption with different strength levels, algorithms, modes, and padding schemes.

## Features

- **Variable Strength Levels**: Pre-configured strength presets (WEAK, MEDIUM, STRONG)
- **Multiple Algorithms**: AES, DES, TripleDES, Rabbit, RC4
- **Configurable Modes**: ECB, CBC, CFB, OFB, CTR
- **Padding Schemes**: PKCS7, ISO10126, ANSI_X923, ISO97971, ZeroPadding, NoPadding
- **Hash Algorithms**: MD5, SHA1, SHA256, SHA384, SHA512
- **Key Derivation**: PBKDF2 with configurable iterations
- **HMAC Support**: For data integrity verification
- **Encrypt-then-MAC**: Secure authenticated encryption
- **TypeScript Support**: Full type definitions
- **Browser & Node.js**: Works in both environments

## Installation

```bash
npm install jsencrypt
```

## Usage

### Basic Usage

```javascript
const { VariableStrengthEncryptor, EncryptionStrength } = require('jsencrypt');

// Create an encryptor with default (STRONG) settings
const encryptor = new VariableStrengthEncryptor();

// Encrypt with password
const encrypted = encryptor.encryptWithPassword('Hello, World!', 'my-password');
console.log('Encrypted:', encrypted.ciphertext);

// Decrypt with password
const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, 'my-password');
console.log('Decrypted:', decrypted.plaintext);
```

### Using Different Strength Levels

```javascript
const { VariableStrengthEncryptor, EncryptionStrength } = require('jsencrypt');

// Weak encryption (128-bit AES, ECB mode)
const weakEncryptor = new VariableStrengthEncryptor(EncryptionStrength.WEAK);

// Medium encryption (192-bit AES, CBC mode)
const mediumEncryptor = new VariableStrengthEncryptor(EncryptionStrength.MEDIUM);

// Strong encryption (256-bit AES, CBC mode) - default
const strongEncryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
```

### Custom Configuration

```javascript
const { VariableStrengthEncryptor, EncryptionAlgorithm, EncryptionMode, HashAlgorithm } = require('jsencrypt');

const encryptor = new VariableStrengthEncryptor({
  algorithm: EncryptionAlgorithm.AES,
  keySize: 256,
  mode: EncryptionMode.CTR,
  padding: 'Pkcs7',
  hashAlgorithm: HashAlgorithm.SHA512,
  iterations: 10000
});

const encrypted = encryptor.encryptWithPassword('Secret data', 'password');
```

### Using Raw Keys

```javascript
const { VariableStrengthEncryptor } = require('jsencrypt');

const encryptor = new VariableStrengthEncryptor();

// Generate a random key
const key = encryptor.generateKey();

// Encrypt with the key
const encrypted = encryptor.encrypt('Secret data', key);

// Decrypt with the same key
const decrypted = encryptor.decrypt(encrypted.ciphertext, key);
```

### Quick Encryption

```javascript
const { QuickEncrypt, EncryptionStrength } = require('jsencrypt');

// Quick encryption with default settings
const encrypted = QuickEncrypt.encrypt('Hello', 'password');
const decrypted = QuickEncrypt.decrypt(encrypted.ciphertext, 'password', encrypted.salt);

// Quick encryption with specific strength
const encrypted = QuickEncrypt.encryptWithStrength('Hello', 'password', EncryptionStrength.STRONG);
const decrypted = QuickEncrypt.decryptWithStrength(encrypted.ciphertext, 'password', EncryptionStrength.STRONG, encrypted.salt);
```

### Encrypt and Sign (Authenticated Encryption)

```javascript
const { VariableStrengthEncryptor } = require('jsencrypt');

const encryptor = new VariableStrengthEncryptor();

// Encrypt and sign with different keys
const { ciphertext, hmac, salt } = encryptor.encryptAndSign(
  'Secret message',
  'encryption-key',
  'mac-key'
);

// Decrypt and verify
const result = encryptor.decryptAndVerify(
  ciphertext,
  'encryption-key',
  hmac,
  'mac-key'
);

if (result.verified && result.success) {
  console.log('Message:', result.plaintext);
}
```

### Hashing

```javascript
const { VariableStrengthEncryptor } = require('jsencrypt');

const encryptor = new VariableStrengthEncryptor();

// Hash data using configured hash algorithm
const hash = encryptor.hash('data to hash');
console.log('Hash:', hash);

// Create HMAC signature
const hmac = encryptor.hmac('data', 'secret-key');
console.log('HMAC:', hmac);
```

### Configuration Management

```javascript
const { VariableStrengthEncryptor, EncryptionStrength } = require('jsencrypt');

const encryptor = new VariableStrengthEncryptor();

// Get current configuration
const config = encryptor.getConfig();
console.log('Current config:', config);

// Update configuration
encryptor.updateConfig({
  keySize: 192,
  iterations: 5000
});

// Change strength level
encryptor.setStrength(EncryptionStrength.MEDIUM);

// Get security rating (1-10)
const rating = encryptor.getSecurityRating();
console.log('Security rating:', rating, '/10');

// Get human-readable description
const description = encryptor.getConfigDescription();
console.log('Config:', description);
```

## API Reference

### VariableStrengthEncryptor

#### Constructor

```typescript
new VariableStrengthEncryptor(config: EncryptionConfig | EncryptionStrength)
```

Creates a new encryptor with the specified configuration or strength level.

#### Methods

- `encrypt(data: string | Uint8Array, key: string | WordArray | Uint8Array): EncryptionResult`
  - Encrypts data with the specified key

- `decrypt(ciphertext: string, key: string | WordArray | Uint8Array): DecryptionResult`
  - Decrypts ciphertext with the specified key

- `encryptWithPassword(data: string | Uint8Array, password: string, options?: Partial<KeyDerivationOptions>): EncryptionResult`
  - Encrypts data using password-based encryption

- `decryptWithPassword(ciphertext: string, password: string, salt?: string): DecryptionResult`
  - Decrypts data using password-based decryption

- `encryptWithStrength(data: string | Uint8Array, key: string | WordArray | Uint8Array, strength: EncryptionStrength): EncryptionResult`
  - Encrypts data with a specific strength level

- `getConfig(): EncryptionConfig`
  - Gets the current configuration

- `updateConfig(config: Partial<EncryptionConfig>): void`
  - Updates the configuration

- `setStrength(strength: EncryptionStrength): void`
  - Sets the encryption strength level

- `generateKey(): WordArray`
  - Generates a random key

- `generateKeyBase64(): string`
  - Generates a random key as base64 string

- `generateKeyHex(): string`
  - Generates a random key as hex string

- `generateSalt(length?: number): string`
  - Generates a random salt

- `generateIVBase64(): string`
  - Generates a random IV as base64 string

- `hash(data: string | Uint8Array): string`
  - Hashes data using the configured hash algorithm

- `hmac(data: string | Uint8Array, key: string | WordArray | Uint8Array): string`
  - Creates an HMAC signature

- `encryptAndSign(data: string | Uint8Array, key: string | WordArray | Uint8Array, macKey?: string | WordArray | Uint8Array): { ciphertext: string; hmac: string; iv?: string; salt?: string }`
  - Encrypts and signs data (encrypt-then-mac)

- `decryptAndVerify(ciphertext: string, key: string | WordArray | Uint8Array, hmac: string, macKey?: string | WordArray | Uint8Array): DecryptionResult & { verified: boolean }`
  - Decrypts and verifies data

- `getSecurityRating(): number`
  - Gets the security rating (1-10)

- `getConfigDescription(): string`
  - Gets a human-readable description of the configuration

### QuickEncrypt

Quick utility functions for common operations:

- `QuickEncrypt.encrypt(data: string, password: string): EncryptionResult`
- `QuickEncrypt.decrypt(ciphertext: string, password: string, salt?: string): DecryptionResult`
- `QuickEncrypt.encryptWithStrength(data: string, password: string, strength: EncryptionStrength): EncryptionResult`
- `QuickEncrypt.decryptWithStrength(ciphertext: string, password: string, strength: EncryptionStrength, salt?: string): DecryptionResult`

### Types

#### EncryptionStrength

- `WEAK`: 128-bit AES, ECB mode, SHA256 hash, 1000 iterations
- `MEDIUM`: 192-bit AES, CBC mode, SHA384 hash, 5000 iterations
- `STRONG`: 256-bit AES, CBC mode, SHA512 hash, 10000 iterations
- `CUSTOM`: User-defined configuration

#### EncryptionAlgorithm

- `AES`: Advanced Encryption Standard
- `DES`: Data Encryption Standard (56-bit key)
- `TripleDES`: Triple DES (168-bit key)
- `Rabbit`: Rabbit stream cipher
- `RC4`: RC4 stream cipher

#### EncryptionMode

- `ECB`: Electronic Codebook Mode
- `CBC`: Cipher Block Chaining Mode
- `CFB`: Cipher Feedback Mode
- `OFB`: Output Feedback Mode
- `CTR`: Counter Mode

#### PaddingScheme

- `Pkcs7`: PKCS#7 padding (default)
- `Iso10126`: ISO 10126 padding
- `AnsiX923`: ANSI X.923 padding
- `Iso97971`: ISO 9797-1 padding
- `ZeroPadding`: Zero padding
- `NoPadding`: No padding

#### HashAlgorithm

- `MD5`: MD5 hash (128-bit)
- `SHA1`: SHA-1 hash (160-bit)
- `SHA256`: SHA-256 hash (256-bit)
- `SHA384`: SHA-384 hash (384-bit)
- `SHA512`: SHA-512 hash (512-bit)

## Security Considerations

1. **Strength Levels**: 
   - WEAK: Suitable for non-sensitive data, fast but less secure
   - MEDIUM: Good balance of security and performance
   - STRONG: Recommended for sensitive data, highest security

2. **Key Management**:
   - Always use strong, random keys
   - Never hardcode keys in source code
   - Store keys securely

3. **Passwords**:
   - Use strong passwords with high entropy
   - Consider using a key derivation function with high iteration count

4. **Algorithms**:
   - AES is recommended for most use cases
   - Avoid DES and RC4 for new applications
   - Use CBC or CTR mode for better security than ECB

5. **Authenticated Encryption**:
   - Use `encryptAndSign` and `decryptAndVerify` for data integrity
   - This provides both confidentiality and integrity

## Performance

The encryption system is optimized for both security and performance. Here are approximate performance characteristics:

- **WEAK**: Fastest, suitable for bulk encryption
- **MEDIUM**: Balanced, good for most applications
- **STRONG**: Slower due to higher iteration count, best for sensitive data

## Browser Usage

```html
<script src="https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.2.0/crypto-js.min.js"></script>
<script src="jsencrypt.js"></script>
<script>
  const encryptor = new JSEncrypt.VariableStrengthEncryptor();
  const encrypted = encryptor.encryptWithPassword('Hello', 'password');
  console.log(encrypted.ciphertext);
</script>
```

## Building

```bash
npm install
npm run build
npm test
```

## License

MIT

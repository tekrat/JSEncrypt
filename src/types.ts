/**
 * Encryption strength levels
 */
export enum EncryptionStrength {
  /** Weak encryption - 128-bit key, fast but less secure */
  WEAK = 'weak',
  /** Medium encryption - 192-bit key, balanced security and performance */
  MEDIUM = 'medium',
  /** Strong encryption - 256-bit key, high security */
  STRONG = 'strong',
  /** Custom encryption - user-defined key size */
  CUSTOM = 'custom'
}

/**
 * Encryption algorithm types
 */
export enum EncryptionAlgorithm {
  AES = 'AES',
  DES = 'DES',
  TRIPLE_DES = 'TripleDES',
  RABBIT = 'Rabbit',
  RC4 = 'RC4'
}

/**
 * Hash algorithm types for key derivation
 */
export enum HashAlgorithm {
  MD5 = 'MD5',
  SHA1 = 'SHA1',
  SHA256 = 'SHA256',
  SHA384 = 'SHA384',
  SHA512 = 'SHA512'
}

/**
 * Encryption mode types
 */
export enum EncryptionMode {
  ECB = 'ECB',
  CBC = 'CBC',
  CFB = 'CFB',
  OFB = 'OFB',
  CTR = 'CTR'
}

/**
 * Padding schemes
 */
export enum PaddingScheme {
  PKCS7 = 'Pkcs7',
  ISO10126 = 'Iso10126',
  ANSI_X923 = 'AnsiX923',
  ISO97971 = 'Iso97971',
  ZERO_PADDING = 'ZeroPadding',
  NO_PADDING = 'NoPadding'
}

/**
 * Configuration for variable strength encryption
 */
export interface EncryptionConfig {
  /** Strength level (preset configurations) */
  strength?: EncryptionStrength;
  
  /** Custom key size in bits (used when strength is CUSTOM) */
  keySize?: number;
  
  /** Encryption algorithm */
  algorithm?: EncryptionAlgorithm;
  
  /** Hash algorithm for key derivation */
  hashAlgorithm?: HashAlgorithm;
  
  /** Encryption mode */
  mode?: EncryptionMode;
  
  /** Padding scheme */
  padding?: PaddingScheme;
  
  /** Number of iterations for PBKDF2 key derivation */
  iterations?: number;
  
  /** Salt for key derivation (auto-generated if not provided) */
  salt?: string;
  
  /** Initialization Vector (auto-generated if not provided) */
  iv?: string;
}

/**
 * Result of encryption operation
 */
export interface EncryptionResult {
  /** Encrypted data as base64 string */
  ciphertext: string;
  
  /** Initialization Vector used (for modes that require it) */
  iv?: string;
  
  /** Salt used for key derivation */
  salt?: string;
  
  /** Algorithm used */
  algorithm: EncryptionAlgorithm;
  
  /** Key size in bits */
  keySize: number;
  
  /** Encryption mode used */
  mode: EncryptionMode;
  
  /** Padding scheme used */
  padding: PaddingScheme;
  
  /** Hash algorithm used for key derivation */
  hashAlgorithm: HashAlgorithm;
  
  /** Timestamp of encryption */
  timestamp: number;
}

/**
 * Result of decryption operation
 */
export interface DecryptionResult {
  /** Decrypted data as UTF-8 string */
  plaintext: string;
  
  /** Timestamp of decryption */
  timestamp: number;
  
  /** Whether decryption was successful */
  success: boolean;
  
  /** Error message if decryption failed */
  error?: string;
}

/**
 * Key derivation options
 */
export interface KeyDerivationOptions {
  /** Password/phrase to derive key from */
  password: string;
  
  /** Salt for key derivation */
  salt?: string;
  
  /** Hash algorithm */
  hashAlgorithm?: HashAlgorithm;
  
  /** Number of iterations */
  iterations?: number;
  
  /** Desired key length in bytes */
  keyLength?: number;
}

/**
 * Preset configurations for each strength level
 */
export const STRENGTH_PRESETS: Record<EncryptionStrength, EncryptionConfig> = {
  [EncryptionStrength.WEAK]: {
    algorithm: EncryptionAlgorithm.AES,
    keySize: 128,
    hashAlgorithm: HashAlgorithm.SHA256,
    mode: EncryptionMode.ECB,
    padding: PaddingScheme.PKCS7,
    iterations: 1000
  },
  [EncryptionStrength.MEDIUM]: {
    algorithm: EncryptionAlgorithm.AES,
    keySize: 192,
    hashAlgorithm: HashAlgorithm.SHA384,
    mode: EncryptionMode.CBC,
    padding: PaddingScheme.PKCS7,
    iterations: 5000
  },
  [EncryptionStrength.STRONG]: {
    algorithm: EncryptionAlgorithm.AES,
    keySize: 256,
    hashAlgorithm: HashAlgorithm.SHA512,
    mode: EncryptionMode.CBC,
    padding: PaddingScheme.PKCS7,
    iterations: 10000
  },
  [EncryptionStrength.CUSTOM]: {
    algorithm: EncryptionAlgorithm.AES,
    keySize: 256,
    hashAlgorithm: HashAlgorithm.SHA512,
    mode: EncryptionMode.CBC,
    padding: PaddingScheme.PKCS7,
    iterations: 10000
  }
};

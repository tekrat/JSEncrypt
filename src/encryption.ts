import CryptoJS from 'crypto-js';
import {
  EncryptionStrength,
  EncryptionAlgorithm,
  HashAlgorithm,
  EncryptionMode,
  PaddingScheme,
  EncryptionConfig,
  EncryptionResult,
  DecryptionResult,
  KeyDerivationOptions,
  STRENGTH_PRESETS
} from './types';

/**
 * Variable Strength Encryption System
 * 
 * Provides configurable encryption with different strength levels and algorithms.
 * Supports AES, DES, TripleDES, Rabbit, and RC4 algorithms with various modes and padding schemes.
 */
export class VariableStrengthEncryptor {
  private config: EncryptionConfig;
  private static readonly DEFAULT_STRENGTH = EncryptionStrength.STRONG;

  /**
   * Creates a new encryptor with the specified configuration
   * @param config Encryption configuration or strength level
   */
  constructor(config: EncryptionConfig | EncryptionStrength = EncryptionStrength.STRONG) {
    if (typeof config === 'string') {
      // If just a strength level is provided, use the preset
      this.config = { ...STRENGTH_PRESETS[config], strength: config };
    } else {
      // Merge with preset based on strength level, or use defaults
      const strength = config.strength || VariableStrengthEncryptor.DEFAULT_STRENGTH;
      const preset = STRENGTH_PRESETS[strength];
      this.config = {
        ...preset,
        ...config,
        strength: config.strength || strength,
        // Override preset values with user-provided values
        algorithm: config.algorithm || preset.algorithm,
        keySize: config.keySize || preset.keySize,
        hashAlgorithm: config.hashAlgorithm || preset.hashAlgorithm,
        mode: config.mode || preset.mode,
        padding: config.padding || preset.padding,
        iterations: config.iterations !== undefined ? config.iterations : preset.iterations
      };
    }
  }

  /**
   * Gets the current configuration
   */
  getConfig(): EncryptionConfig {
    return { ...this.config };
  }

  /**
   * Sets the encryption strength level
   * @param strength The strength level to use
   */
  setStrength(strength: EncryptionStrength): void {
    const preset = STRENGTH_PRESETS[strength];
    this.config = {
      ...preset,
      // Preserve any custom settings that were explicitly set
      keySize: this.config.strength === EncryptionStrength.CUSTOM ? this.config.keySize : preset.keySize,
      algorithm: this.config.strength === EncryptionStrength.CUSTOM ? this.config.algorithm : preset.algorithm,
      hashAlgorithm: this.config.strength === EncryptionStrength.CUSTOM ? this.config.hashAlgorithm : preset.hashAlgorithm,
      mode: this.config.strength === EncryptionStrength.CUSTOM ? this.config.mode : preset.mode,
      padding: this.config.strength === EncryptionStrength.CUSTOM ? this.config.padding : preset.padding,
      iterations: this.config.strength === EncryptionStrength.CUSTOM ? this.config.iterations : preset.iterations,
      strength: strength
    };
  }

  /**
   * Updates the configuration with new values
   * @param config Partial configuration to update
   */
  updateConfig(config: Partial<EncryptionConfig>): void {
    this.config = { ...this.config, ...config };
    
    // If strength is set to a preset, apply preset values for undefined fields
    if (config.strength && config.strength !== EncryptionStrength.CUSTOM) {
      const preset = STRENGTH_PRESETS[config.strength];
      this.config = {
        ...preset,
        ...this.config,
        strength: config.strength
      };
    }
  }

  /**
   * Derives a key from a password using PBKDF2
   * @param options Key derivation options
   * @returns Derived key as WordArray
   */
  private deriveKey(options: KeyDerivationOptions): CryptoJS.lib.WordArray {
    const hashAlg = this.mapHashAlgorithm(options.hashAlgorithm || this.config.hashAlgorithm!);
    const iterations = options.iterations || this.config.iterations || 1000;
    const keyLength = options.keyLength || (this.config.keySize || 256) / 8;
    const salt = options.salt || this.config.salt || CryptoJS.lib.WordArray.random(16);
    
    // Store the salt for later use in decryption
    if (!options.salt && !this.config.salt) {
      this.config.salt = salt.toString(CryptoJS.enc.Base64);
    }
    
    return CryptoJS.PBKDF2(
      options.password,
      salt,
      {
        keySize: keyLength,
        iterations: iterations,
        hasher: hashAlg
      }
    );
  }

  /**
   * Maps our HashAlgorithm enum to CryptoJS hash function
   */
  private mapHashAlgorithm(alg: HashAlgorithm): any {
    switch (alg) {
      case HashAlgorithm.MD5:
        return CryptoJS.algo.MD5;
      case HashAlgorithm.SHA1:
        return CryptoJS.algo.SHA1;
      case HashAlgorithm.SHA256:
        return CryptoJS.algo.SHA256;
      case HashAlgorithm.SHA384:
        return CryptoJS.algo.SHA384;
      case HashAlgorithm.SHA512:
        return CryptoJS.algo.SHA512;
      default:
        return CryptoJS.algo.SHA256;
    }
  }

  /**
   * Maps our EncryptionAlgorithm enum to CryptoJS cipher
   */
  private getCipher(algorithm: EncryptionAlgorithm): any {
    switch (algorithm) {
      case EncryptionAlgorithm.AES:
        return CryptoJS.AES;
      case EncryptionAlgorithm.DES:
        return CryptoJS.DES;
      case EncryptionAlgorithm.TRIPLE_DES:
        return CryptoJS.TripleDES;
      case EncryptionAlgorithm.RABBIT:
        return CryptoJS.Rabbit;
      case EncryptionAlgorithm.RC4:
        return CryptoJS.RC4;
      default:
        return CryptoJS.AES;
    }
  }

  /**
   * Maps our EncryptionMode enum to CryptoJS mode
   */
  private mapMode(mode: EncryptionMode): any {
    switch (mode) {
      case EncryptionMode.ECB:
        return CryptoJS.mode.ECB;
      case EncryptionMode.CBC:
        return CryptoJS.mode.CBC;
      case EncryptionMode.CFB:
        return CryptoJS.mode.CFB;
      case EncryptionMode.OFB:
        return CryptoJS.mode.OFB;
      case EncryptionMode.CTR:
        return CryptoJS.mode.CTR;
      default:
        return CryptoJS.mode.CBC;
    }
  }

  /**
   * Maps our PaddingScheme enum to CryptoJS padding
   */
  private mapPadding(padding: PaddingScheme): any {
    switch (padding) {
      case PaddingScheme.PKCS7:
        return CryptoJS.pad.Pkcs7;
      case PaddingScheme.ISO10126:
        return CryptoJS.pad.Iso10126;
      case PaddingScheme.ANSI_X923:
        return CryptoJS.pad.AnsiX923;
      case PaddingScheme.ISO97971:
        return CryptoJS.pad.Iso97971;
      case PaddingScheme.ZERO_PADDING:
        return CryptoJS.pad.ZeroPadding;
      case PaddingScheme.NO_PADDING:
        return CryptoJS.pad.NoPadding;
      default:
        return CryptoJS.pad.Pkcs7;
    }
  }

  /**
   * Generates a random initialization vector
   * @param algorithm The encryption algorithm
   * @returns IV as WordArray
   */
  private generateIV(algorithm: EncryptionAlgorithm): CryptoJS.lib.WordArray {
    // Different algorithms have different block sizes
    switch (algorithm) {
      case EncryptionAlgorithm.AES:
      case EncryptionAlgorithm.DES:
      case EncryptionAlgorithm.TRIPLE_DES:
        return CryptoJS.lib.WordArray.random(8); // 64 bits for DES, 128 bits for AES
      case EncryptionAlgorithm.RABBIT:
      case EncryptionAlgorithm.RC4:
        return CryptoJS.lib.WordArray.random(16); // 128 bits
      default:
        return CryptoJS.lib.WordArray.random(16);
    }
  }

  /**
   * Encrypts data using the configured settings
   * @param data Data to encrypt (string or Uint8Array)
   * @param key Key as string, WordArray, or Uint8Array
   * @returns EncryptionResult containing ciphertext and metadata
   */
  encrypt(data: string | Uint8Array, key: string | CryptoJS.lib.WordArray | Uint8Array): EncryptionResult {
    const startTime = Date.now();
    
    // Convert data to WordArray
    let dataWordArray: CryptoJS.lib.WordArray;
    if (typeof data === 'string') {
      dataWordArray = CryptoJS.enc.Utf8.parse(data);
    } else {
      dataWordArray = CryptoJS.lib.WordArray.create(data as any);
    }

    // Convert key to WordArray
    let keyWordArray: CryptoJS.lib.WordArray;
    if (typeof key === 'string') {
      // If key is a string, derive it using PBKDF2
      keyWordArray = this.deriveKey({ password: key });
    } else if (key instanceof Uint8Array) {
      keyWordArray = CryptoJS.lib.WordArray.create(key as any);
    } else {
      keyWordArray = key as CryptoJS.lib.WordArray;
    }

    // Get cipher and configuration
    const cipher = this.getCipher(this.config.algorithm!);
    const mode = this.mapMode(this.config.mode!);
    const padding = this.mapPadding(this.config.padding!);
    
    // Generate or use existing IV
    let iv: CryptoJS.lib.WordArray | undefined;
    if (this.config.iv) {
      iv = CryptoJS.enc.Base64.parse(this.config.iv);
    } else if (this.config.mode !== EncryptionMode.ECB) {
      iv = this.generateIV(this.config.algorithm!);
      this.config.iv = iv.toString(CryptoJS.enc.Base64);
    }

    // Create cipher configuration
    const cipherConfig: any = {
      mode: mode,
      padding: padding
    };
    
    if (iv) {
      cipherConfig.iv = iv;
    }

    // Encrypt the data
    const encrypted = cipher.encrypt(dataWordArray, keyWordArray, cipherConfig);
    
    // Build result
    const result: EncryptionResult = {
      ciphertext: encrypted.toString(),
      iv: this.config.iv,
      salt: this.config.salt,
      algorithm: this.config.algorithm!,
      keySize: this.config.keySize || (keyWordArray.sigBytes * 8),
      mode: this.config.mode!,
      padding: this.config.padding!,
      hashAlgorithm: this.config.hashAlgorithm!,
      timestamp: startTime
    };

    return result;
  }

  /**
   * Encrypts data using password-based encryption
   * @param data Data to encrypt
   * @param password Password to use for encryption
   * @param options Optional key derivation options
   * @returns EncryptionResult containing ciphertext and metadata
   */
  encryptWithPassword(
    data: string | Uint8Array,
    password: string,
    options?: Partial<KeyDerivationOptions>
  ): EncryptionResult {
    // Store whether we had existing salt and iv
    const hadOriginalSalt = this.config.salt !== undefined;
    const hadOriginalIV = this.config.iv !== undefined;
    
    // Store original salt and iv to restore after
    const originalSalt = this.config.salt;
    const originalIV = this.config.iv;
    
    // Clear salt and iv so they get generated fresh
    this.config.salt = undefined;
    this.config.iv = undefined;
    
    try {
      const result = this.encrypt(data, password);
      
      // Restore original values if they existed
      if (originalSalt) this.config.salt = originalSalt;
      if (originalIV) this.config.iv = originalIV;
      
      return result;
    } catch (error) {
      // Restore original values on error
      if (originalSalt) this.config.salt = originalSalt;
      if (originalIV) this.config.iv = originalIV;
      throw error;
    }
  }

  /**
   * Decrypts data using the configured settings
   * @param ciphertext Encrypted data as base64 string
   * @param key Key as string, WordArray, or Uint8Array
   * @returns DecryptionResult containing plaintext and metadata
   */
  decrypt(ciphertext: string, key: string | CryptoJS.lib.WordArray | Uint8Array): DecryptionResult {
    const startTime = Date.now();
    
    // Convert key to WordArray
    let keyWordArray: CryptoJS.lib.WordArray;
    if (typeof key === 'string') {
      // If key is a string, derive it using PBKDF2
      // We need to use the same salt that was used for encryption
      const salt = this.config.salt ? CryptoJS.enc.Base64.parse(this.config.salt) : undefined;
      keyWordArray = CryptoJS.PBKDF2(
        key,
        salt || key, // Fallback to key as salt if no salt stored
        {
          keySize: (this.config.keySize || 256) / 8,
          iterations: this.config.iterations || 1000,
          hasher: this.mapHashAlgorithm(this.config.hashAlgorithm!)
        }
      );
    } else if (key instanceof Uint8Array) {
      keyWordArray = CryptoJS.lib.WordArray.create(key as any);
    } else {
      keyWordArray = key as CryptoJS.lib.WordArray;
    }

    try {
      // Get cipher and configuration
      const cipher = this.getCipher(this.config.algorithm!);
      const mode = this.mapMode(this.config.mode!);
      const padding = this.mapPadding(this.config.padding!);

      // Parse ciphertext
      const encrypted = CryptoJS.lib.CipherParams.create({
        ciphertext: CryptoJS.enc.Base64.parse(ciphertext)
      });

      // Create cipher configuration for decryption
      const cipherConfig: any = {
        mode: mode,
        padding: padding
      };
      
      // Set IV if available
      if (this.config.iv) {
        cipherConfig.iv = CryptoJS.enc.Base64.parse(this.config.iv);
      }

      // Decrypt the data
      const decrypted = cipher.decrypt(encrypted, keyWordArray, cipherConfig);
      
      // Convert to UTF-8 string
      const plaintext = decrypted.toString(CryptoJS.enc.Utf8);

      return {
        plaintext: plaintext,
        timestamp: startTime,
        success: true
      };
    } catch (error) {
      return {
        plaintext: '',
        timestamp: startTime,
        success: false,
        error: error instanceof Error ? error.message : 'Decryption failed'
      };
    }
  }

  /**
   * Decrypts data using password-based decryption
   * @param ciphertext Encrypted data
   * @param password Password used for encryption
   * @param salt Salt used for key derivation (optional, uses stored salt if available)
   * @param iv IV used for encryption (optional, uses stored IV if available)
   * @returns DecryptionResult containing plaintext and metadata
   */
  decryptWithPassword(
    ciphertext: string,
    password: string,
    salt?: string,
    iv?: string
  ): DecryptionResult {
    // Store original salt and iv to restore after
    const originalSalt = this.config.salt;
    const originalIV = this.config.iv;
    
    // Use provided salt and iv or stored values
    if (salt) {
      this.config.salt = salt;
    }
    if (iv) {
      this.config.iv = iv;
    }
    
    try {
      const result = this.decrypt(ciphertext, password);
      
      // Restore original salt and iv
      this.config.salt = originalSalt;
      this.config.iv = originalIV;
      
      return result;
    } catch (error) {
      // Restore original salt and iv on error
      this.config.salt = originalSalt;
      this.config.iv = originalIV;
      throw error;
    }
  }

  /**
   * Encrypts data with a specific strength level
   * @param data Data to encrypt
   * @param key Key for encryption
   * @param strength Strength level to use
   * @returns EncryptionResult
   */
  encryptWithStrength(
    data: string | Uint8Array,
    key: string | CryptoJS.lib.WordArray | Uint8Array,
    strength: EncryptionStrength
  ): EncryptionResult {
    const originalConfig = { ...this.config };
    
    try {
      this.setStrength(strength);
      return this.encrypt(data, key);
    } finally {
      // Restore original configuration
      this.config = originalConfig;
    }
  }

  /**
   * Generates a random key of the configured size
   * @returns Random key as WordArray
   */
  generateKey(): CryptoJS.lib.WordArray {
    const keySizeBytes = (this.config.keySize || 256) / 8;
    return CryptoJS.lib.WordArray.random(keySizeBytes);
  }

  /**
   * Generates a random key as base64 string
   * @returns Random key as base64 string
   */
  generateKeyBase64(): string {
    return this.generateKey().toString(CryptoJS.enc.Base64);
  }

  /**
   * Generates a random key as hex string
   * @returns Random key as hex string
   */
  generateKeyHex(): string {
    return this.generateKey().toString(CryptoJS.enc.Hex);
  }

  /**
   * Generates a random salt
   * @param length Length in bytes (default: 16)
   * @returns Salt as base64 string
   */
  generateSalt(length: number = 16): string {
    return CryptoJS.lib.WordArray.random(length).toString(CryptoJS.enc.Base64);
  }

  /**
   * Generates a random IV
   * @returns IV as base64 string
   */
  generateIVBase64(): string {
    const iv = this.generateIV(this.config.algorithm!);
    return iv.toString(CryptoJS.enc.Base64);
  }

  /**
   * Hashes data using the configured hash algorithm
   * @param data Data to hash
   * @returns Hash as hex string
   */
  hash(data: string | Uint8Array): string {
    let dataWordArray: CryptoJS.lib.WordArray;
    if (typeof data === 'string') {
      dataWordArray = CryptoJS.enc.Utf8.parse(data);
    } else {
      dataWordArray = CryptoJS.lib.WordArray.create(data as any);
    }

    const hashAlg = this.mapHashAlgorithm(this.config.hashAlgorithm!);
    return hashAlg.create().update(dataWordArray).finalize().toString(CryptoJS.enc.Hex);
  }

  /**
   * Creates a HMAC signature for data
   * @param data Data to sign
   * @param key Key for HMAC
   * @returns HMAC signature as hex string
   */
  hmac(data: string | Uint8Array, key: string | CryptoJS.lib.WordArray | Uint8Array): string {
    let dataWordArray: CryptoJS.lib.WordArray;
    let keyWordArray: CryptoJS.lib.WordArray;
    
    if (typeof data === 'string') {
      dataWordArray = CryptoJS.enc.Utf8.parse(data);
    } else {
      dataWordArray = CryptoJS.lib.WordArray.create(data as any);
    }

    if (typeof key === 'string') {
      keyWordArray = CryptoJS.enc.Utf8.parse(key);
    } else if (key instanceof Uint8Array) {
      keyWordArray = CryptoJS.lib.WordArray.create(key as any);
    } else {
      keyWordArray = key as CryptoJS.lib.WordArray;
    }

    const hashAlg = this.mapHashAlgorithm(this.config.hashAlgorithm!);
    return CryptoJS.HmacSHA256(dataWordArray, keyWordArray).toString(CryptoJS.enc.Hex);
  }

  /**
   * Encrypts and signs data (encrypt-then-mac)
   * @param data Data to encrypt and sign
   * @param key Encryption key
   * @param macKey MAC key (optional, uses encryption key if not provided)
   * @returns Object containing ciphertext and HMAC
   */
  encryptAndSign(
    data: string | Uint8Array,
    key: string | CryptoJS.lib.WordArray | Uint8Array,
    macKey?: string | CryptoJS.lib.WordArray | Uint8Array
  ): { ciphertext: string; hmac: string; iv?: string; salt?: string } {
    const encryptionResult = this.encrypt(data, key);
    const hmacKey = macKey || key;
    const hmacSignature = this.hmac(encryptionResult.ciphertext, hmacKey);
    
    return {
      ciphertext: encryptionResult.ciphertext,
      hmac: hmacSignature,
      iv: encryptionResult.iv,
      salt: encryptionResult.salt
    };
  }

  /**
   * Decrypts and verifies data
   * @param ciphertext Encrypted data
   * @param key Decryption key
   * @param hmac HMAC signature
   * @param macKey MAC key (optional, uses decryption key if not provided)
   * @returns DecryptionResult with verification status
   */
  decryptAndVerify(
    ciphertext: string,
    key: string | CryptoJS.lib.WordArray | Uint8Array,
    hmac: string,
    macKey?: string | CryptoJS.lib.WordArray | Uint8Array
  ): DecryptionResult & { verified: boolean } {
    const hmacKey = macKey || key;
    
    // First verify the HMAC
    const computedHmac = this.hmac(ciphertext, hmacKey);
    const verified = computedHmac === hmac;
    
    if (!verified) {
      return {
        plaintext: '',
        timestamp: Date.now(),
        success: false,
        verified: false,
        error: 'HMAC verification failed'
      };
    }

    // Then decrypt
    const decryptionResult = this.decrypt(ciphertext, key);
    
    return {
      ...decryptionResult,
      verified: true
    };
  }

  /**
   * Gets the current strength level's security rating (1-10)
   */
  getSecurityRating(): number {
    switch (this.config.strength) {
      case EncryptionStrength.WEAK:
        return 3;
      case EncryptionStrength.MEDIUM:
        return 7;
      case EncryptionStrength.STRONG:
        return 10;
      case EncryptionStrength.CUSTOM:
        // Rate custom based on key size and algorithm
        let rating = 5;
        if (this.config.algorithm === EncryptionAlgorithm.AES) {
          rating += 2;
        }
        if (this.config.keySize && this.config.keySize >= 256) {
          rating += 3;
        } else if (this.config.keySize && this.config.keySize >= 192) {
          rating += 2;
        } else if (this.config.keySize && this.config.keySize >= 128) {
          rating += 1;
        }
        if (this.config.mode === EncryptionMode.CBC || this.config.mode === EncryptionMode.CTR) {
          rating += 1;
        }
        if (this.config.hashAlgorithm === HashAlgorithm.SHA512) {
          rating += 1;
        }
        return Math.min(rating, 10);
      default:
        return 5;
    }
  }

  /**
   * Gets a human-readable description of the current configuration
   */
  getConfigDescription(): string {
    return `Encryption: ${this.config.algorithm} ${this.config.keySize || '256'}-bit, ` +
           `Mode: ${this.config.mode}, ` +
           `Padding: ${this.config.padding}, ` +
           `Hash: ${this.config.hashAlgorithm}, ` +
           `Strength: ${this.config.strength || 'custom'}, ` +
           `Security Rating: ${this.getSecurityRating()}/10`;
  }
}

/**
 * Utility functions for quick encryption/decryption
 */
export const QuickEncrypt = {
  /**
   * Quick encryption with default strong settings
   */
  encrypt: (data: string, password: string): EncryptionResult => {
    const encryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
    return encryptor.encryptWithPassword(data, password);
  },

  /**
   * Quick decryption with default strong settings
   */
  decrypt: (ciphertext: string, password: string, salt?: string, iv?: string): DecryptionResult => {
    const encryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
    return encryptor.decryptWithPassword(ciphertext, password, salt, iv);
  },

  /**
   * Quick encryption with specific strength
   */
  encryptWithStrength: (data: string, password: string, strength: EncryptionStrength): EncryptionResult => {
    const encryptor = new VariableStrengthEncryptor(strength);
    return encryptor.encryptWithPassword(data, password);
  },

  /**
   * Quick decryption with specific strength
   */
  decryptWithStrength: (ciphertext: string, password: string, strength: EncryptionStrength, salt?: string, iv?: string): DecryptionResult => {
    const encryptor = new VariableStrengthEncryptor(strength);
    return encryptor.decryptWithPassword(ciphertext, password, salt, iv);
  }
};

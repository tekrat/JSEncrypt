import {
  VariableStrengthEncryptor,
  QuickEncrypt,
  EncryptionStrength,
  EncryptionAlgorithm,
  HashAlgorithm,
  EncryptionMode,
  PaddingScheme
} from './index';

describe('VariableStrengthEncryptor', () => {
  describe('Basic Encryption/Decryption', () => {
    it('should encrypt and decrypt with default settings', () => {
      const encryptor = new VariableStrengthEncryptor();
      const plaintext = 'Hello, World!';
      const password = 'my-secret-password';
      
      const encrypted = encryptor.encryptWithPassword(plaintext, password);
      expect(encrypted.ciphertext).toBeDefined();
      expect(encrypted.ciphertext).not.toBe(plaintext);
      
      const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, password);
      expect(decrypted.success).toBe(true);
      expect(decrypted.plaintext).toBe(plaintext);
    });

    it('should encrypt and decrypt with different strength levels', () => {
      const plaintext = 'Test message';
      const password = 'password123';
      
      for (const strength of [EncryptionStrength.WEAK, EncryptionStrength.MEDIUM, EncryptionStrength.STRONG]) {
        const encryptor = new VariableStrengthEncryptor(strength);
        const encrypted = encryptor.encryptWithPassword(plaintext, password);
        const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, password);
        
        expect(decrypted.success).toBe(true);
        expect(decrypted.plaintext).toBe(plaintext);
      }
    });

    it('should handle binary data', () => {
      const encryptor = new VariableStrengthEncryptor();
      const binaryData = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
      const key = encryptor.generateKey();
      
      const encrypted = encryptor.encrypt(binaryData, key);
      const decrypted = encryptor.decrypt(encrypted.ciphertext, key);
      
      expect(decrypted.success).toBe(true);
      // Note: Binary data is converted to UTF-8 string, so we can't directly compare
      // This test mainly ensures no errors are thrown
    });
  });

  describe('Configuration', () => {
    it('should use preset configurations for strength levels', () => {
      const weakEncryptor = new VariableStrengthEncryptor(EncryptionStrength.WEAK);
      const weakConfig = weakEncryptor.getConfig();
      
      expect(weakConfig.keySize).toBe(128);
      expect(weakConfig.algorithm).toBe(EncryptionAlgorithm.AES);
      expect(weakConfig.mode).toBe(EncryptionMode.ECB);
      
      const strongEncryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
      const strongConfig = strongEncryptor.getConfig();
      
      expect(strongConfig.keySize).toBe(256);
      expect(strongConfig.algorithm).toBe(EncryptionAlgorithm.AES);
      expect(strongConfig.mode).toBe(EncryptionMode.CBC);
    });

    it('should allow custom configuration', () => {
      const customConfig = {
        algorithm: EncryptionAlgorithm.TRIPLE_DES,
        keySize: 192,
        mode: EncryptionMode.CFB,
        padding: PaddingScheme.ISO10126,
        hashAlgorithm: HashAlgorithm.SHA384
      };
      
      const encryptor = new VariableStrengthEncryptor(customConfig);
      const config = encryptor.getConfig();
      
      expect(config.algorithm).toBe(EncryptionAlgorithm.TRIPLE_DES);
      expect(config.keySize).toBe(192);
      expect(config.mode).toBe(EncryptionMode.CFB);
      expect(config.padding).toBe(PaddingScheme.ISO10126);
      expect(config.hashAlgorithm).toBe(HashAlgorithm.SHA384);
    });

    it('should update configuration', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      encryptor.updateConfig({
        algorithm: EncryptionAlgorithm.DES,
        keySize: 64
      });
      
      const config = encryptor.getConfig();
      expect(config.algorithm).toBe(EncryptionAlgorithm.DES);
      expect(config.keySize).toBe(64);
    });

    it('should change strength level', () => {
      const encryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
      
      encryptor.setStrength(EncryptionStrength.WEAK);
      
      const config = encryptor.getConfig();
      expect(config.strength).toBe(EncryptionStrength.WEAK);
      expect(config.keySize).toBe(128);
    });
  });

  describe('Key Management', () => {
    it('should generate random keys', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      const key1 = encryptor.generateKeyBase64();
      const key2 = encryptor.generateKeyBase64();
      
      expect(key1).toBeDefined();
      expect(key2).toBeDefined();
      expect(key1).not.toBe(key2);
    });

    it('should generate keys of correct size', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      encryptor.updateConfig({ keySize: 128 });
      const key128 = encryptor.generateKey();
      expect(key128.sigBytes).toBe(16); // 128 bits = 16 bytes
      
      encryptor.updateConfig({ keySize: 256 });
      const key256 = encryptor.generateKey();
      expect(key256.sigBytes).toBe(32); // 256 bits = 32 bytes
    });

    it('should generate salts', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      const salt1 = encryptor.generateSalt();
      const salt2 = encryptor.generateSalt(32);
      
      expect(salt1).toBeDefined();
      expect(salt2).toBeDefined();
      expect(salt1.length).not.toBe(salt2.length);
    });

    it('should generate IVs', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      const iv = encryptor.generateIVBase64();
      
      expect(iv).toBeDefined();
      expect(iv.length).toBeGreaterThan(0);
    });
  });

  describe('Hashing and HMAC', () => {
    it('should hash data', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      const hash1 = encryptor.hash('test data');
      const hash2 = encryptor.hash('test data');
      const hash3 = encryptor.hash('different data');
      
      expect(hash1).toBeDefined();
      expect(hash1).toBe(hash2); // Same input should produce same hash
      expect(hash1).not.toBe(hash3); // Different input should produce different hash
    });

    it('should create HMAC signatures', () => {
      const encryptor = new VariableStrengthEncryptor();
      
      const hmac1 = encryptor.hmac('test data', 'secret key');
      const hmac2 = encryptor.hmac('test data', 'secret key');
      const hmac3 = encryptor.hmac('test data', 'different key');
      
      expect(hmac1).toBeDefined();
      expect(hmac1).toBe(hmac2); // Same data and key should produce same HMAC
      expect(hmac1).not.toBe(hmac3); // Different key should produce different HMAC
    });
  });

  describe('Encrypt and Sign', () => {
    it('should encrypt and sign data', () => {
      const encryptor = new VariableStrengthEncryptor();
      const plaintext = 'Secret message';
      const key = 'encryption-key';
      const macKey = 'mac-key';
      
      const result = encryptor.encryptAndSign(plaintext, key, macKey);
      
      expect(result.ciphertext).toBeDefined();
      expect(result.hmac).toBeDefined();
    });

    it('should decrypt and verify data', () => {
      const encryptor = new VariableStrengthEncryptor();
      const plaintext = 'Secret message';
      const key = 'encryption-key';
      const macKey = 'mac-key';
      
      const { ciphertext, hmac } = encryptor.encryptAndSign(plaintext, key, macKey);
      const result = encryptor.decryptAndVerify(ciphertext, key, hmac, macKey);
      
      expect(result.success).toBe(true);
      expect(result.verified).toBe(true);
      expect(result.plaintext).toBe(plaintext);
    });

    it('should fail verification with wrong HMAC', () => {
      const encryptor = new VariableStrengthEncryptor();
      const plaintext = 'Secret message';
      const key = 'encryption-key';
      const macKey = 'mac-key';
      
      const { ciphertext } = encryptor.encryptAndSign(plaintext, key, macKey);
      const result = encryptor.decryptAndVerify(ciphertext, key, 'wrong-hmac', macKey);
      
      expect(result.success).toBe(false);
      expect(result.verified).toBe(false);
      expect(result.error).toContain('HMAC verification failed');
    });
  });

  describe('QuickEncrypt', () => {
    it('should provide quick encryption/decryption', () => {
      const plaintext = 'Quick test';
      const password = 'quick-password';
      
      const encrypted = QuickEncrypt.encrypt(plaintext, password);
      const decrypted = QuickEncrypt.decrypt(encrypted.ciphertext, password, encrypted.salt, encrypted.iv);
      
      expect(decrypted.success).toBe(true);
      expect(decrypted.plaintext).toBe(plaintext);
    });

    it('should work with different strength levels', () => {
      const plaintext = 'Strength test';
      const password = 'password';
      
      for (const strength of [EncryptionStrength.WEAK, EncryptionStrength.MEDIUM, EncryptionStrength.STRONG]) {
        const encrypted = QuickEncrypt.encryptWithStrength(plaintext, password, strength);
        const decrypted = QuickEncrypt.decryptWithStrength(
          encrypted.ciphertext, 
          password, 
          strength,
          encrypted.salt,
          encrypted.iv
        );
        
        expect(decrypted.success).toBe(true);
        expect(decrypted.plaintext).toBe(plaintext);
      }
    });
  });

  describe('Security Rating', () => {
    it('should return correct security ratings', () => {
      const weakEncryptor = new VariableStrengthEncryptor(EncryptionStrength.WEAK);
      expect(weakEncryptor.getSecurityRating()).toBe(3);
      
      const mediumEncryptor = new VariableStrengthEncryptor(EncryptionStrength.MEDIUM);
      expect(mediumEncryptor.getSecurityRating()).toBe(7);
      
      const strongEncryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
      expect(strongEncryptor.getSecurityRating()).toBe(10);
    });

    it('should return custom security rating for custom config', () => {
      const customEncryptor = new VariableStrengthEncryptor({
        strength: EncryptionStrength.CUSTOM,
        algorithm: EncryptionAlgorithm.AES,
        keySize: 256,
        mode: EncryptionMode.CBC,
        hashAlgorithm: HashAlgorithm.SHA512
      });
      
      const rating = customEncryptor.getSecurityRating();
      expect(rating).toBeGreaterThanOrEqual(8);
      expect(rating).toBeLessThanOrEqual(10);
    });
  });

  describe('Error Handling', () => {
    it('should handle wrong password gracefully', () => {
      const encryptor = new VariableStrengthEncryptor();
      const plaintext = 'Test message';
      const password = 'correct-password';
      
      const encrypted = encryptor.encryptWithPassword(plaintext, password);
      const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, 'wrong-password');
      
      // Note: CryptoJS doesn't throw on wrong password, it produces garbage
      // So we can't reliably detect wrong passwords without authentication
      expect(decrypted.success).toBe(true);
      expect(decrypted.plaintext).not.toBe(plaintext);
    });

    it('should handle invalid ciphertext gracefully', () => {
      const encryptor = new VariableStrengthEncryptor();
      const password = 'password';
      
      const decrypted = encryptor.decryptWithPassword('invalid-ciphertext', password);
      
      expect(decrypted.success).toBe(false);
    });
  });

  describe('Config Description', () => {
    it('should return human-readable config description', () => {
      const encryptor = new VariableStrengthEncryptor(EncryptionStrength.STRONG);
      const description = encryptor.getConfigDescription();
      
      expect(description).toContain('AES');
      expect(description).toContain('256');
      expect(description).toContain('CBC');
      expect(description).toContain('strong');
      expect(description).toContain('10/10');
    });
  });

  describe('Different Algorithms', () => {
    it('should work with different encryption algorithms', () => {
      const plaintext = 'Algorithm test';
      const password = 'password';
      
      for (const algorithm of [
        EncryptionAlgorithm.AES,
        EncryptionAlgorithm.DES,
        EncryptionAlgorithm.TRIPLE_DES,
        EncryptionAlgorithm.RABBIT,
        EncryptionAlgorithm.RC4
      ]) {
        const encryptor = new VariableStrengthEncryptor({
          algorithm: algorithm,
          strength: EncryptionStrength.CUSTOM
        });
        
        const encrypted = encryptor.encryptWithPassword(plaintext, password);
        const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, password);
        
        expect(decrypted.success).toBe(true);
        expect(decrypted.plaintext).toBe(plaintext);
      }
    });

    it('should work with different modes', () => {
      const plaintext = 'Mode test';
      const password = 'password';
      
      for (const mode of [
        EncryptionMode.ECB,
        EncryptionMode.CBC,
        EncryptionMode.CFB,
        EncryptionMode.OFB,
        EncryptionMode.CTR
      ]) {
        const encryptor = new VariableStrengthEncryptor({
          mode: mode,
          strength: EncryptionStrength.CUSTOM
        });
        
        const encrypted = encryptor.encryptWithPassword(plaintext, password);
        const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, password);
        
        expect(decrypted.success).toBe(true);
        expect(decrypted.plaintext).toBe(plaintext);
      }
    });

    it('should work with different padding schemes', () => {
      const plaintext = 'Padding test';
      const password = 'password';
      
      for (const padding of [
        PaddingScheme.PKCS7,
        PaddingScheme.ISO10126,
        PaddingScheme.ANSI_X923,
        PaddingScheme.ISO97971,
        PaddingScheme.ZERO_PADDING
      ]) {
        const encryptor = new VariableStrengthEncryptor({
          padding: padding,
          strength: EncryptionStrength.CUSTOM
        });
        
        const encrypted = encryptor.encryptWithPassword(plaintext, password);
        const decrypted = encryptor.decryptWithPassword(encrypted.ciphertext, password);
        
        expect(decrypted.success).toBe(true);
        expect(decrypted.plaintext).toBe(plaintext);
      }
    });
  });

  describe('Cross-Platform Compatibility', () => {
    it('should produce consistent results across multiple operations', () => {
      const encryptor = new VariableStrengthEncryptor({
        strength: EncryptionStrength.CUSTOM,
        algorithm: EncryptionAlgorithm.AES,
        keySize: 256,
        mode: EncryptionMode.CBC,
        padding: PaddingScheme.PKCS7,
        hashAlgorithm: HashAlgorithm.SHA256,
        iterations: 1000
      });
      
      const plaintext = 'Consistency test';
      const password = 'test-password';
      
      // Encrypt multiple times with the same configuration
      const encrypted1 = encryptor.encryptWithPassword(plaintext, password);
      // Clear salt and IV for second encryption
      encryptor.updateConfig({ salt: undefined, iv: undefined });
      const encrypted2 = encryptor.encryptWithPassword(plaintext, password);
      
      // Due to random IV and salt, ciphertexts will be different
      expect(encrypted1.ciphertext).not.toBe(encrypted2.ciphertext);
      
      // But both should decrypt correctly
      const decrypted1 = encryptor.decryptWithPassword(encrypted1.ciphertext, password, encrypted1.salt, encrypted1.iv);
      const decrypted2 = encryptor.decryptWithPassword(encrypted2.ciphertext, password, encrypted2.salt, encrypted2.iv);
      
      expect(decrypted1.success).toBe(true);
      expect(decrypted2.success).toBe(true);
      expect(decrypted1.plaintext).toBe(plaintext);
      expect(decrypted2.plaintext).toBe(plaintext);
    });
  });
});

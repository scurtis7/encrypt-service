package com.scurtis.encrypt.service;

import com.scurtis.encrypt.config.AppConfig;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.InvalidParameterSpecException;
import java.security.spec.KeySpec;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
@RequiredArgsConstructor
public class EncryptService {

    private final AppConfig appConfig;

    private Cipher cipher;
    private SecretKey secretKey;
    private IvParameterSpec ivParameterSpec;

    public String generateKey() {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
            keyGenerator.init(256);
            SecretKey secretKey = keyGenerator.generateKey();
            String key = Base64.getEncoder().encodeToString(secretKey.getEncoded());
            log.info("Generated key: {}", key);
            return key;
        } catch (NoSuchAlgorithmException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    public SecretKey getKeyFromPassword() {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            KeySpec spec = new PBEKeySpec(appConfig.getPassword().toCharArray(), appConfig.getSalt().getBytes(), 65536, 256);
            return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    public IvParameterSpec getIVInternal() throws InvalidParameterSpecException, NoSuchPaddingException, NoSuchAlgorithmException {
        AlgorithmParameters params = getCipher().getParameters();
        byte[] iv = params.getParameterSpec(IvParameterSpec.class).getIV();
        return new IvParameterSpec(iv);
    }

    public IvParameterSpec generateIv() {
        byte[] iv = appConfig.getIv().getBytes();
        return new IvParameterSpec(iv);
    }

    public String encrypt(String data) {
        try {
            getCipher().init(Cipher.ENCRYPT_MODE, getSecretKey(), getIV());
            byte[] cipherText = getCipher().doFinal(data.getBytes());
            return Base64.getEncoder().encodeToString(cipherText);
        } catch (NoSuchPaddingException | IllegalBlockSizeException | NoSuchAlgorithmException | BadPaddingException | InvalidAlgorithmParameterException | InvalidKeyException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    public String decrypt(String data) {
        try {
            getCipher().init(Cipher.DECRYPT_MODE, getSecretKey(), getIV());
            byte[] plainText = getCipher().doFinal(Base64.getDecoder().decode(data));
            return new String(plainText);
        } catch (NoSuchPaddingException | IllegalBlockSizeException | NoSuchAlgorithmException
                 | BadPaddingException | InvalidAlgorithmParameterException | InvalidKeyException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    private Cipher getCipher() throws NoSuchPaddingException, NoSuchAlgorithmException {
        if (cipher == null) {
            cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        }
        return cipher;
    }

    private SecretKey getSecretKey() {
        if (secretKey == null) {
            secretKey = getKeyFromPassword();
        }
        return secretKey;
    }

    private IvParameterSpec getIV() {
        if (ivParameterSpec == null) {
            ivParameterSpec = generateIv();
        }
        return ivParameterSpec;
    }

}

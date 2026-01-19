package com.scurtis.encrypt.service;

import com.scurtis.encrypt.config.AppConfig;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
@RequiredArgsConstructor
public class EncryptThreeDesService {

    /*
     * Stopped before getting this class to work
     */


    private final AppConfig appConfig;

    private Cipher cipher;
    private SecretKeySpec secretKey;
    private IvParameterSpec ivParameterSpec;

    public String encrypt(String data) {
        try {
            getCipher().init(Cipher.ENCRYPT_MODE, getSecretKey(), getIV());
            byte[] byteData = data.getBytes(StandardCharsets.UTF_8);
            byte[] encryptedData = getCipher().doFinal(byteData);
            return Base64.getEncoder().encodeToString(encryptedData);
        } catch (NoSuchPaddingException | IllegalBlockSizeException | NoSuchAlgorithmException | BadPaddingException | InvalidAlgorithmParameterException | InvalidKeyException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    public String decrypt(String data) {
        try {
            getCipher().init(Cipher.DECRYPT_MODE, getSecretKey(), getIV());
            byte[] decryptedBytes = cipher.doFinal(data.getBytes());
            return new String(decryptedBytes, StandardCharsets.UTF_8);
        } catch (NoSuchPaddingException | IllegalBlockSizeException | NoSuchAlgorithmException
                 | BadPaddingException | InvalidAlgorithmParameterException | InvalidKeyException e) {
            log.error(e.getMessage(), e);
            return null;
        }
    }

    private Cipher getCipher() throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException {
        if (cipher == null) {
            cipher = Cipher.getInstance("TripleDES/CBC/PKCS5Padding");
        }
        return cipher;
    }

    private SecretKeySpec getSecretKey() {
        if (secretKey == null) {
            byte[] byteKey = appConfig.getPasswordDes().getBytes();
            secretKey = new SecretKeySpec(byteKey, "TripleDES");
        }
        return secretKey;
    }

    private IvParameterSpec getIV() {
        if (ivParameterSpec == null) {
            byte[] iv = appConfig.getIvDes().getBytes();
            ivParameterSpec = new IvParameterSpec(iv);
        }
        return ivParameterSpec;
    }


}

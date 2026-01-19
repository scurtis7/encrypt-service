package com.scurtis.encrypt.service;

//import com.password4j.Password;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class HashService {

//    public String generatePasswordHash(String password) {
//        return Password.hash(password)
//            .addRandomSalt()
//            .addPepper()
//            .withArgon2()
//            .getResult();
//    }
//
//    public boolean validatePasswordHash(String original, String hashed) {
//        return Password.check(original, hashed)
//            .addPepper()
//            .withArgon2();
//    }

    public String generatePasswordHash(String password) {
        try {
            SecureRandom secureRandom = new SecureRandom();
            byte[] salt = new byte[16];
            secureRandom.nextBytes(salt);
            KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, 512);
            SecretKeyFactory secretKeyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
            byte[] hash = secretKeyFactory.generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }

    public boolean validatePasswordHash(String original, String hashed) {
        return false;
    }

}

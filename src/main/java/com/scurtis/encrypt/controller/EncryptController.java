package com.scurtis.encrypt.controller;


import com.scurtis.encrypt.dto.ClientSecretDto;
import com.scurtis.encrypt.service.EncryptService;
import com.scurtis.encrypt.service.EncryptThreeDesService;
import com.scurtis.encrypt.service.HashService;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.spec.InvalidKeySpecException;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.RandomStringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@Slf4j
@RestController
@RequiredArgsConstructor
public class EncryptController {

    private final EncryptService encryptService;
    private final HashService hashService;
    private final EncryptThreeDesService encryptThreeDesService;

    @GetMapping(value = "generate/clientSecret")
    public ClientSecretDto generateClientSecret() {
        ClientSecretDto dto = new ClientSecretDto();
        String clientSecret = encryptService.generateKey();
        String clientSecretHash = hashService.generatePasswordHash(clientSecret);
        dto.setClientSecret(clientSecret);
        dto.setClientSecretHash(clientSecretHash);
        return dto;
    }

    @GetMapping(value = "generate/secret")
    public String generateSecret(@RequestParam int length) {
        String allowedCharacters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890-+~!$*.";
        return RandomStringUtils.insecure().next(length, allowedCharacters);
    }

    @GetMapping(value = "generate/alphanumeric/key")
    public String generateKey(@RequestParam int length) {
        return RandomStringUtils.insecure().nextAlphanumeric(length);
    }

    @GetMapping(value = "generate/aes/key")
    public String generateAesKey() {
        return encryptService.generateKey();
    }

    @GetMapping(value = "generate/password/key")
    public SecretKey generatePasswordKey() {
        return encryptService.getKeyFromPassword();
    }

    @GetMapping(value = "generate/iv")
    public IvParameterSpec generateIv() {
        return encryptService.generateIv();
    }

    @GetMapping(value = "generate/uuid")
    public String generateUuid() {
        return UUID.randomUUID().toString();
    }

    @PostMapping(value = "encrypt")
    public String encrypt(@RequestBody String data) {
        return encryptService.encrypt(data);
    }

    @PostMapping(value = "decrypt")
    public String decrypt(@RequestBody String data) {
        return encryptService.decrypt(data);
    }

    @PostMapping(value = "encrypt/3des")
    public String encryptDes(@RequestBody String data) {
        return encryptThreeDesService.encrypt(data);
    }

    @PostMapping(value = "decrypt/3des")
    public String decryptDes(@RequestBody String data) {
        return encryptThreeDesService.decrypt(data);
    }

    @PostMapping(value = "hash/password")
    public String hashPassword(@RequestBody String data) {
        return hashService.generatePasswordHash(data);
    }

    @PostMapping(value = "validate/password/{password}")
    public Boolean validateHashedPassword(@PathVariable String password, @RequestBody String hashedPassword) throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchProviderException {
        return hashService.validatePasswordHash(password, hashedPassword);
    }

}

package com.scurtis.encrypt.dto;

import lombok.Data;

@Data
public class ClientSecretDto {

    private String clientSecret;
    private String clientSecretHash;

}

package com.scurtis.encrypt.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import static org.springframework.util.Assert.hasText;

@Getter
@Setter
@Configuration
@ConfigurationProperties(value = "auth")
public class AppConfig {

    private String password;
    private String salt;
    private String iv;
    private String passwordDes;
    private String ivDes;

    @PostConstruct
    public void postConstruct() {
        hasText(this.password, "The auth.password property is required");
        hasText(this.salt, "The auth.salt property is required");
        hasText(this.iv, "The auth.iv property is required");
        hasText(this.passwordDes, "The auth.passwordDes property is required");
        hasText(this.ivDes, "The auth.ivDes property is required");
    }

}

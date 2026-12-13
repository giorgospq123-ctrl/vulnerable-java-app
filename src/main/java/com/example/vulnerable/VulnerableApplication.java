package com.example.vulnerable;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@SpringBootApplication
public class VulnerableApplication {

    public static final String JWT_SECRET = "super_secret_jwt_key_12345";
    public static final String ADMIN_PASSWORD = "admin123";
    public static final String DB_PASSWORD = "password123";
    public static final String API_KEY = "AKIA_FAKE_JAVA_KEY_FOR_TESTING_ONLY";

    public static void main(String[] args) {
        SpringApplication.run(VulnerableApplication.class, args);
    }

    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                        .allowedOrigins("http://localhost:3000")
                        .allowedMethods("GET", "POST", "PUT", "DELETE")
                        .allowedHeaders("Content-Type", "Authorization")
                        .allowCredentials(true);
            }
        };
    }
}
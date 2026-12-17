// Panda Test Java app - RISKY example. Made up for testing Falcon Scan.
package com.pandatest.shop;

import javax.net.ssl.*;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf().disable().authorizeRequests().anyRequest().permitAll();
        return http.build();
    }

    public void trustEveryone() {
        HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
    }
}

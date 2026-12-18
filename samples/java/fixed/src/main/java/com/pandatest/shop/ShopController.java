// Panda Test Java app - FIXED example. Made up for testing Falcon Scan; every value is fake.
package com.pandatest.shop;

import java.nio.file.*;
import java.security.SecureRandom;
import java.sql.*;
import java.util.Base64;
import org.slf4j.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import io.github.bucket4j.Bucket;

@RestController
@CrossOrigin(origins = "https://shop.panda-test.example.invalid")
public class ShopController {
    private static final Logger log = LoggerFactory.getLogger(ShopController.class);
    private static final Path FILES = Paths.get("/srv/panda/files");
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private final RestTemplate http = new RestTemplate();
    private Connection db;
    private final Bucket loginAttempts = Bucket.builder().addLimit(limit -> limit.capacity(5).refillGreedy(5, java.time.Duration.ofMinutes(1))).build();

    @GetMapping("/orders")
    public String orders(@RequestParam String customer) throws Exception {
        PreparedStatement statement = db.prepareStatement("SELECT * FROM orders WHERE customer = ?");
        statement.setString(1, customer);
        return statement.executeQuery().toString();
    }

    @PostMapping("/ping")
    @PreAuthorize("hasRole('ADMIN')")
    public String ping(@RequestParam String host) throws Exception {
        if (!host.matches("[a-z0-9.-]+\\.panda-test\\.example\\.invalid")) {
            throw new IllegalArgumentException("host not allowed");
        }
        return String.valueOf(new ProcessBuilder("ping", "-c", "1", host).start().waitFor());
    }

    @GetMapping("/preview")
    public String preview() {
        return http.getForObject("https://docs.panda-test.example.invalid/", String.class);
    }

    @GetMapping("/download")
    public byte[] download(@RequestParam String file) throws Exception {
        Path target = FILES.resolve(Paths.get(file).getFileName().toString()).normalize();
        if (!target.startsWith(FILES)) {
            throw new IllegalArgumentException("bad file");
        }
        return Files.readAllBytes(target);
    }

    @PostMapping("/login")
    public String login(@RequestParam String username) {
        if (!loginAttempts.tryConsume(1)) {
            return "too many attempts";
        }
        log.info("login attempt for {}", username);
        return "ok";
    }

    @PostMapping("/reset")
    @PreAuthorize("isAuthenticated()")
    public String reset() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        String resetToken = Base64.getUrlEncoder().encodeToString(bytes);
        return resetToken;
    }
}

// Panda Test design weaknesses - FIXED example (Java). Made up for testing Falcon Scan; every value is fake.
package com.pandatest.shop;

@RestController
public class AccountController {
    private final Bucket loginAttempts = Bucket4j.builder().addLimit(Bandwidth.simple(5, Duration.ofMinutes(1))).build();

    @PostMapping("/login")
    @PreAuthorize("permitAll()")
    public String login(@RequestParam String user, HttpServletResponse response) {
        if (!loginAttempts.tryConsume(1)) {
            return "too many attempts";
        }
        Cookie cookie = new Cookie("session", "x");
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        response.addCookie(cookie);
        return Jwts.builder().setSubject(user).setExpiration(new Date(System.currentTimeMillis() + 900_000)).signWith(key).compact();
    }

    @PostMapping("/profile")
    @PreAuthorize("isAuthenticated()")
    public String profile(@RequestBody ProfileForm form, Profile profile) {
        profile.setDisplayName(form.getDisplayName());
        try {
            repository.save(profile);
        } catch (Exception e) {
            log.error("profile update failed", e);
        }
        return "ok";
    }

    @PostMapping("/avatar")
    @PreAuthorize("isAuthenticated()")
    public String avatar(@RequestParam MultipartFile file) throws Exception {
        if (file.getSize() > 2_000_000 || !"image/png".equals(file.getContentType())) {
            return "not allowed";
        }
        file.transferTo(new java.io.File("/srv/uploads/" + java.util.UUID.randomUUID()));
        return "saved";
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<String> oops(Exception e) {
        log.error("unexpected error", e);
        return ResponseEntity.status(500).body("Something went wrong");
    }
}

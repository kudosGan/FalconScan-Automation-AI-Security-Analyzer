// Panda Test design weaknesses - RISKY example (Java). Made up for testing Falcon Scan; every value is fake.
package com.pandatest.shop;

@RestController
public class AccountController {
    @PostMapping("/login")
    @PreAuthorize("permitAll()")
    public String login(@RequestParam String user, HttpServletResponse response) {
        Cookie cookie = new Cookie("session", "x");
        cookie.setHttpOnly(false);
        response.addCookie(cookie);
        return Jwts.builder().setSubject(user).signWith(key).compact();
    }

    @PostMapping("/profile")
    @PreAuthorize("isAuthenticated()")
    public String profile(@RequestBody ProfileForm form, Profile profile) {
        BeanUtils.copyProperties(form, profile);
        try {
            repository.save(profile);
        } catch (Exception e) { }
        return "ok";
    }

    @PostMapping("/avatar")
    @PreAuthorize("isAuthenticated()")
    public String avatar(@RequestParam MultipartFile file) throws Exception {
        file.transferTo(new java.io.File("/srv/uploads/avatar"));
        return "saved";
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<String> oops(Exception e) {
        return ResponseEntity.status(500).body(ExceptionUtils.getStackTrace(e));
    }
}

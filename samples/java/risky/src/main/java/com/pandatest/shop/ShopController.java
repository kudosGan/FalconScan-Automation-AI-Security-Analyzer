// Panda Test Java app - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
package com.pandatest.shop;

import java.io.*;
import java.net.URL;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import java.util.Random;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;
import com.auth0.jwt.JWT;
import org.slf4j.*;
import org.springframework.web.bind.annotation.*;

@RestController
@CrossOrigin
public class ShopController {
    private static final Logger log = LoggerFactory.getLogger(ShopController.class);
    private Connection db;

    @GetMapping("/orders")
    public String orders(@RequestParam String customer) throws Exception {
        String query = "SELECT * FROM orders WHERE customer = '" + customer + "'";
        ResultSet rows = db.createStatement().executeQuery(query);
        return rows.toString();
    }

    @PostMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host);
        return String.valueOf(p.waitFor());
    }

    @PostMapping("/restore")
    public Object restore(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        return in.readObject();
    }

    @GetMapping("/preview")
    public String preview(@RequestParam String url) throws Exception {
        return new String(new URL(url).openStream().readAllBytes());
    }

    @GetMapping("/download")
    public byte[] download(@RequestParam String file) throws Exception {
        return Files.readAllBytes(Paths.get("/srv/panda/files/" + file));
    }

    @GetMapping("/go")
    public void go(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        response.sendRedirect(next);
    }

    @GetMapping("/hello")
    public void hello(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        response.getWriter().write("<h1>Hello " + name + "</h1>");
    }

    @PostMapping("/import")
    public String importXml(@RequestBody String xml) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes())).toString();
    }

    @GetMapping("/me")
    public String me(@RequestHeader("Authorization") String header) {
        return JWT.decode(header).getSubject();
    }

    @PostMapping("/login")
    public String login(@RequestParam String password) throws Exception {
        log.info("login attempt with password {}", password);
        if (password.equals("PandaTestMaster1")) {
            return "welcome back, admin";
        }
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        return new String(md5.digest(password.getBytes()));
    }

    @PostMapping("/reset")
    public String reset() {
        String resetToken = String.valueOf(new Random().nextInt(999999));
        return resetToken;
    }
}

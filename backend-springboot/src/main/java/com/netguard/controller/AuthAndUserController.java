package com.netguard.controller;

import com.netguard.dto.AuthResponse;
import com.netguard.dto.CreateUserRequest;
import com.netguard.dto.LoginRequest;
import com.netguard.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class AuthAndUserController {

    private final AuthService authService;

    public AuthAndUserController(AuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/auth/bootstrap-status")
    public ResponseEntity<?> bootstrapStatus() {
        return ResponseEntity.ok(Map.of("needsSetup", authService.needsBootstrap()));
    }

    @PostMapping("/auth/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request));
    }

    @PostMapping("/auth/register")
    public ResponseEntity<?> register(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @GetMapping("/users")
    public ResponseEntity<?> listUsers() {
        return ResponseEntity.ok(authService.listUsers());
    }

    @PostMapping("/users")
    public ResponseEntity<?> createUser(@Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.ok(authService.createUser(request));
    }

    @PutMapping("/users/{id}/approve")
    public ResponseEntity<?> approveUser(@PathVariable String id) {
        return ResponseEntity.ok(authService.approveUser(id));
    }

    @PutMapping("/users/{id}/reject")
    public ResponseEntity<?> rejectUser(
            @PathVariable String id,
            Authentication authentication) {
        String actingUsername = authentication != null ? authentication.getName() : "";
        return ResponseEntity.ok(authService.rejectUser(id, actingUsername));
    }

    @DeleteMapping("/users/{id}")
    public ResponseEntity<?> deleteUser(
            @PathVariable String id,
            Authentication authentication) {
        String actingUsername = authentication != null ? authentication.getName() : "";
        return ResponseEntity.ok(authService.deleteUser(id, actingUsername));
    }

    @PutMapping("/users/{id}/role")
    public ResponseEntity<?> updateUserRole(
            @PathVariable String id,
            @RequestBody Map<String, String> body,
            Authentication authentication) {
        String actingUsername = authentication != null ? authentication.getName() : "";
        return ResponseEntity.ok(authService.updateUserRole(id, body.get("role"), actingUsername));
    }
}
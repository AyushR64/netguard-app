package com.netguard.service;

import com.netguard.dto.AuthResponse;
import com.netguard.dto.CreateUserRequest;
import com.netguard.dto.LoginRequest;
import com.netguard.entity.User;
import com.netguard.repository.UserRepository;
import com.netguard.security.JwtUtil;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;

    public AuthService(
            AuthenticationManager authenticationManager,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtUtil jwtUtil) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
    }

    public AuthResponse login(LoginRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        String token = jwtUtil.generateToken(user.getUsername(), user.getRole());
        return new AuthResponse(token, user.getUsername(), user.getRole());
    }

    public Map<String, Object> createUser(CreateUserRequest request) {
        String username = request.getUsername().trim();
        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already exists: " + username);
        }

        String normalizedRole = request.getRole().trim().toUpperCase();
        if (!normalizedRole.equals("ADMIN") && !normalizedRole.equals("ANALYST")) {
            throw new IllegalArgumentException("Role must be ADMIN or ANALYST");
        }

        User user = new User(username, passwordEncoder.encode(request.getPassword()), normalizedRole);
        User saved = userRepository.save(user);
        return toSafeUserMap(saved);
    }

    public List<Map<String, Object>> listUsers() {
        return userRepository.findAll().stream()
                .map(this::toSafeUserMap)
                .toList();
    }

    private Map<String, Object> toSafeUserMap(User user) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", user.getId());
        map.put("username", user.getUsername());
        map.put("role", user.getRole());
        map.put("active", user.isActive());
        map.put("createdAt", user.getCreatedAt());
        return map;
    }
}

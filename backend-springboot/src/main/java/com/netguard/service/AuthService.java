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


import java.time.Instant;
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

    public boolean needsBootstrap() {
        return userRepository.count() == 0;
    }

    public AuthResponse login(LoginRequest request) {
        String username = request.getUsername().trim();
        User existing = userRepository.findByUsername(username).orElse(null);

        // Give a clear approval/status error only after verifying the password matches
        if (existing != null && passwordEncoder.matches(request.getPassword(), existing.getPasswordHash())) {
            String status = existing.getApprovalStatus();
            if ("PENDING".equalsIgnoreCase(status)) {
                throw new IllegalArgumentException("Your account is pending administrator approval.");
            }
            if ("REJECTED".equalsIgnoreCase(status)) {
                throw new IllegalArgumentException("Your account access was rejected or revoked by an administrator.");
            }
            if (!existing.isActive()) {
                throw new IllegalArgumentException("Your account has been deactivated. Contact an administrator.");
            }
        }

        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(username, request.getPassword())
        );

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        String token = jwtUtil.generateToken(user.getUsername(), user.getRole());
        return new AuthResponse(token, user.getUsername(), user.getRole());
    }

    public synchronized Map<String, Object> register(LoginRequest request) {
        String username = request.getUsername().trim();
        String password = request.getPassword();

        if (username.length() < 3) {
            throw new IllegalArgumentException("Username must be at least 3 characters long.");
        }
        if (password == null || password.length() < 6) {
            throw new IllegalArgumentException("Password must be at least 6 characters long.");
        }
        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already exists: " + username);
        }

        boolean isFirstUser = userRepository.count() == 0;
        User user;
        String message;

        if (isFirstUser) {
            user = new User(
                    username,
                    passwordEncoder.encode(password),
                    "ADMIN",
                    "APPROVED",
                    true
            );
            message = "Primary Administrator account created. You can sign in now.";
        } else {
            user = new User(
                    username,
                    passwordEncoder.encode(password),
                    "ANALYST",
                    "PENDING",
                    false
            );
            message = "Account request submitted. You can sign in once an administrator approves your account.";
        }

        User saved = userRepository.save(user);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("message", message);
        response.put("autoApproved", isFirstUser);
        response.put("user", UserSummary.from(saved));
        return response;
    }

    public UserSummary createUser(CreateUserRequest request) {
        String username = request.getUsername().trim();
        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("Username already exists: " + username);
        }

        String normalizedRole = request.getRole().trim().toUpperCase();
        if (!normalizedRole.equals("ADMIN") && !normalizedRole.equals("ANALYST")) {
            throw new IllegalArgumentException("Role must be ADMIN or ANALYST");
        }

        User user = new User(username, passwordEncoder.encode(request.getPassword()), normalizedRole);
        return UserSummary.from(userRepository.save(user));
    }

    public UserSummary approveUser(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        user.setApprovalStatus("APPROVED");
        user.setActive(true);
        return UserSummary.from(userRepository.save(user));
    }

    public UserSummary rejectUser(String userId, String actingUsername) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (user.getUsername().equalsIgnoreCase(actingUsername)) {
            throw new IllegalArgumentException("You cannot revoke or reject your own admin account.");
        }

        user.setApprovalStatus("REJECTED");
        user.setActive(false);
        return UserSummary.from(userRepository.save(user));
    }

    public Map<String, Object> deleteUser(String userId, String actingUsername) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (user.getUsername().equalsIgnoreCase(actingUsername)) {
            throw new IllegalArgumentException("You cannot remove your own admin account.");
        }

        userRepository.delete(user);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("message", "User removed successfully.");
        response.put("username", user.getUsername());
        return response;
    }

    public UserSummary updateUserRole(String userId, String newRole, String actingUsername) {
        if (newRole == null || newRole.isBlank()) {
            throw new IllegalArgumentException("Role is required.");
        }

        String normalizedRole = newRole.trim().toUpperCase();
        if (!normalizedRole.equals("ADMIN") && !normalizedRole.equals("ANALYST")) {
            throw new IllegalArgumentException("Role must be ADMIN or ANALYST");
        }

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (user.getUsername().equalsIgnoreCase(actingUsername) && !normalizedRole.equals("ADMIN")) {
            throw new IllegalArgumentException("You cannot demote your own admin account.");
        }
        if (!"APPROVED".equalsIgnoreCase(user.getApprovalStatus())) {
            throw new IllegalArgumentException("Approve the user before changing their role.");
        }

        user.setRole(normalizedRole);
        return UserSummary.from(userRepository.save(user));
    }

    public List<UserSummary> listUsers() {
        return userRepository.findAllByOrderByCreatedAtDesc()
                .stream()
                .map(UserSummary::from)
                .toList();
    }

    public static class UserSummary {
        private final String id;
        private final String username;
        private final String role;
        private final String approvalStatus;
        private final boolean active;
        private final Instant createdAt;

        public UserSummary(String id, String username, String role, String approvalStatus, boolean active, Instant createdAt) {
            this.id = id;
            this.username = username;
            this.role = role;
            this.approvalStatus = approvalStatus;
            this.active = active;
            this.createdAt = createdAt;
        }

        public static UserSummary from(User user) {
            return new UserSummary(
                    user.getId(),
                    user.getUsername(),
                    user.getRole(),
                    user.getApprovalStatus(),
                    user.isActive(),
                    user.getCreatedAt()
            );
        }

        public String getId() { return id; }
        public String getUsername() { return username; }
        public String getRole() { return role; }
        public String getApprovalStatus() { return approvalStatus; }
        public boolean isActive() { return active; }
        public Instant getCreatedAt() { return createdAt; }
    }
}
package com.netguard.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document(collection = "users")
public class User {

    @Id
    private String id;

    @Indexed(unique = true)
    private String username;

    private String passwordHash;
    private String role; // "ADMIN" or "ANALYST"
    private String approvalStatus = "APPROVED"; // "PENDING", "APPROVED", or "REJECTED"
    private boolean active = true;
    private Instant createdAt = Instant.now();

    public User() {}

    // Preserved for seeded admin / admin-created users (immediately active & approved)
    public User(String username, String passwordHash, String role) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.role = role;
        this.approvalStatus = "APPROVED";
        this.active = true;
        this.createdAt = Instant.now();
    }

    // Used for public self-registration (pending admin approval)
    public User(String username, String passwordHash, String role, String approvalStatus, boolean active) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.role = role;
        this.approvalStatus = approvalStatus;
        this.active = active;
        this.createdAt = Instant.now();
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    public String getApprovalStatus() {
        return approvalStatus != null ? approvalStatus : "APPROVED";
    }
    public void setApprovalStatus(String approvalStatus) { this.approvalStatus = approvalStatus; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
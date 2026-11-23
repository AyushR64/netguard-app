package com.netguard.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

@Document(collection = "blocked_ips")
public class BlockedIp {

    @Id
    private String id;

    @Indexed(unique = true)
    private String ipAddress;

    private String reason;
    private String blockedBy;
    private String ruleName;
    private Instant blockedAt = Instant.now();
    private String status; // "BLOCKED" or "UNBLOCKED"

    public BlockedIp() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getBlockedBy() { return blockedBy; }
    public void setBlockedBy(String blockedBy) { this.blockedBy = blockedBy; }

    public String getRuleName() { return ruleName; }
    public void setRuleName(String ruleName) { this.ruleName = ruleName; }

    public Instant getBlockedAt() { return blockedAt; }
    public void setBlockedAt(Instant blockedAt) { this.blockedAt = blockedAt; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
}
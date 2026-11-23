package com.netguard.dto;

import jakarta.validation.constraints.NotBlank;

public class BlockIpRequest {

    @NotBlank(message = "IP address is required")
    private String ipAddress;

    private String reason;

    public BlockIpRequest() {}

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }
}
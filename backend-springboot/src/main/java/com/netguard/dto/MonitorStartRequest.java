package com.netguard.dto;

import jakarta.validation.constraints.NotBlank;

public class MonitorStartRequest {

    @NotBlank(message = "Network interface is required")
    private String interfaceName;

    public MonitorStartRequest() {}

    public String getInterfaceName() { return interfaceName; }
    public void setInterfaceName(String interfaceName) { this.interfaceName = interfaceName; }
}
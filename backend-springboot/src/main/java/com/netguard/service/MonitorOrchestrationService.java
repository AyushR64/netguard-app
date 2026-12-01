package com.netguard.service;

import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.Map;

@Service
@SuppressWarnings("unchecked")
public class MonitorOrchestrationService {

    private final RestClient mlRestClient;
    private final FirewallService firewallService;

    public MonitorOrchestrationService(RestClient mlRestClient, FirewallService firewallService) {
        this.mlRestClient = mlRestClient;
        this.firewallService = firewallService;
    }

    public Map<String, Object> getInterfaces() {
        return mlRestClient.get()
                .uri("/interfaces")
                .retrieve()
                .body(Map.class);
    }

    public Map<String, Object> startMonitoring(String interfaceName) {
        firewallService.syncBlockedIpsToMlService();

        return mlRestClient.post()
                .uri("/monitor/start")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("interface", interfaceName))
                .retrieve()
                .body(Map.class);
    }

    public Map<String, Object> stopMonitoring() {
        return mlRestClient.post()
                .uri("/monitor/stop")
                .retrieve()
                .body(Map.class);
    }

    public Map<String, Object> getStatus() {
        return mlRestClient.get()
                .uri("/monitor/status")
                .retrieve()
                .body(Map.class);
    }

    public Map<String, Object> getMlHealth() {
        try {
            return mlRestClient.get()
                    .uri("/health")
                    .retrieve()
                    .body(Map.class);
        } catch (Exception ex) {
            return Map.of("status", "offline", "error", ex.getMessage());
        }
    }
}
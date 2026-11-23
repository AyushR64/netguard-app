package com.netguard.service;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.Map;

@Service
public class MonitorOrchestrationService {

    private final RestClient mlRestClient;

    public MonitorOrchestrationService(RestClient mlRestClient) {
        this.mlRestClient = mlRestClient;
    }

    public Map<String, Object> getInterfaces() {
        return mlRestClient.get()
                .uri("/interfaces")
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {});
    }

    public Map<String, Object> startMonitoring(String interfaceName) {
        return mlRestClient.post()
                .uri("/monitor/start")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("interface", interfaceName))
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {});
    }

    public Map<String, Object> stopMonitoring() {
        return mlRestClient.post()
                .uri("/monitor/stop")
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {});
    }

    public Map<String, Object> getStatus() {
        return mlRestClient.get()
                .uri("/monitor/status")
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {});
    }

    public Map<String, Object> getMlHealth() {
        try {
            return mlRestClient.get()
                    .uri("/health")
                    .retrieve()
                    .body(new ParameterizedTypeReference<Map<String, Object>>() {});
        } catch (Exception ex) {
            return Map.of("status", "offline", "error", ex.getMessage());
        }
    }
}

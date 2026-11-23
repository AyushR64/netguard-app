package com.netguard.controller;

import com.netguard.entity.DetectionAlert;
import com.netguard.entity.ForecastSnapshot;
import com.netguard.service.EventIngestionService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/internal/events")
public class InternalEventController {

    private final EventIngestionService eventIngestionService;
    private final String expectedApiKey;

    public InternalEventController(
            EventIngestionService eventIngestionService,
            @Value("${internal.api.key}") String expectedApiKey) {
        this.eventIngestionService = eventIngestionService;
        this.expectedApiKey = expectedApiKey;
    }

    @PostMapping("/alert")
    public ResponseEntity<?> receiveAlert(
            @RequestHeader(value = "X-Internal-Api-Key", required = false) String apiKey,
            @RequestBody DetectionAlert alert) {
        if (!expectedApiKey.equals(apiKey)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid internal API key"));
        }
        return ResponseEntity.ok(eventIngestionService.ingestAlert(alert));
    }

    @PostMapping("/forecast")
    public ResponseEntity<?> receiveForecast(
            @RequestHeader(value = "X-Internal-Api-Key", required = false) String apiKey,
            @RequestBody ForecastSnapshot snapshot) {
        if (!expectedApiKey.equals(apiKey)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid internal API key"));
        }
        return ResponseEntity.ok(eventIngestionService.ingestForecast(snapshot));
    }
}
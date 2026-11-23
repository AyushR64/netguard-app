package com.netguard.controller;

import com.netguard.dto.MonitorStartRequest;
import com.netguard.service.MonitorOrchestrationService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/monitor")
public class MonitorController {

    private final MonitorOrchestrationService monitorService;

    public MonitorController(MonitorOrchestrationService monitorService) {
        this.monitorService = monitorService;
    }

    @GetMapping("/interfaces")
    public ResponseEntity<Map<String, Object>> getInterfaces() {
        return ResponseEntity.ok(monitorService.getInterfaces());
    }

    @PostMapping("/start")
    public ResponseEntity<Map<String, Object>> start(@Valid @RequestBody MonitorStartRequest request) {
        return ResponseEntity.ok(monitorService.startMonitoring(request.getInterfaceName()));
    }

    @PostMapping("/stop")
    public ResponseEntity<Map<String, Object>> stop() {
        return ResponseEntity.ok(monitorService.stopMonitoring());
    }

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() {
        return ResponseEntity.ok(monitorService.getStatus());
    }
}

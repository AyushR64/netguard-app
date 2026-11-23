package com.netguard.controller;

import com.netguard.entity.ForecastSnapshot;
import com.netguard.service.DashboardAndReportService;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class DashboardAndReportController {

    private final DashboardAndReportService service;

    public DashboardAndReportController(DashboardAndReportService service) {
        this.service = service;
    }

    @GetMapping("/dashboard/summary")
    public ResponseEntity<Map<String, Object>> getDashboardSummary() {
        return ResponseEntity.ok(service.getDashboardSummary());
    }

    @GetMapping("/reports/alerts")
    public ResponseEntity<Map<String, Object>> getAlertReports(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant startDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant endDate,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String source,
            @RequestParam(required = false) String srcIp,
            @RequestParam(required = false) Boolean onlyAttacks,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size) {
        return ResponseEntity.ok(
                service.searchAlerts(startDate, endDate, category, source, srcIp, onlyAttacks, page, size)
        );
    }

    @GetMapping("/reports/forecasts")
    public ResponseEntity<List<ForecastSnapshot>> getForecastHistory() {
        return ResponseEntity.ok(service.getRecentForecasts());
    }
}

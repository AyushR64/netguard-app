package com.netguard.controller;

import com.netguard.entity.CsvAnalysisJob;
import com.netguard.service.AnalysisService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/analysis")
public class AnalysisController {

    private final AnalysisService analysisService;

    public AnalysisController(AnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping("/csv")
    public ResponseEntity<Map<String, Object>> analyzeCsv(
            @RequestParam("file") MultipartFile file,
            Authentication authentication) throws IOException {
        String username = authentication != null ? authentication.getName() : "unknown";
        return ResponseEntity.ok(analysisService.analyzeCsv(file, username));
    }

    @GetMapping("/jobs")
    public ResponseEntity<List<CsvAnalysisJob>> getRecentJobs() {
        return ResponseEntity.ok(analysisService.getRecentJobs());
    }
}

package com.netguard.service;

import com.netguard.entity.CsvAnalysisJob;
import com.netguard.entity.DetectionAlert;
import com.netguard.repository.CsvAnalysisJobRepository;
import com.netguard.repository.DetectionAlertRepository;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class AnalysisService {

    private final RestClient mlRestClient;
    private final CsvAnalysisJobRepository csvJobRepository;
    private final DetectionAlertRepository alertRepository;

    public AnalysisService(
            RestClient mlRestClient,
            CsvAnalysisJobRepository csvJobRepository,
            DetectionAlertRepository alertRepository) {
        this.mlRestClient = mlRestClient;
        this.csvJobRepository = csvJobRepository;
        this.alertRepository = alertRepository;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> analyzeCsv(MultipartFile file, String uploadedBy) throws IOException {
        if (file.isEmpty()) {
            throw new IllegalArgumentException("Uploaded CSV file is empty");
        }

        String originalFilename = file.getOriginalFilename() != null ? file.getOriginalFilename() : "upload.csv";
        byte[] bytes = file.getBytes();

        ByteArrayResource fileResource = new ByteArrayResource(bytes) {
            @Override
            public String getFilename() {
                return originalFilename;
            }
        };

        MultiValueMap<String, Object> body = new LinkedMultiValueMap<>();
        body.add("file", fileResource);

        Map<String, Object> mlResponse = mlRestClient.post()
                .uri("/predict/csv")
                .contentType(MediaType.MULTIPART_FORM_DATA)
                .body(body)
                .retrieve()
                .body(new ParameterizedTypeReference<Map<String, Object>>() {});

        if (mlResponse == null) {
            throw new IllegalStateException("Empty response from ML service");
        }

        // Persist job summary
        CsvAnalysisJob job = new CsvAnalysisJob();
        job.setFileName(originalFilename);
        job.setUploadedBy(uploadedBy);
        job.setTotalRows(((Number) mlResponse.getOrDefault("totalRows", 0)).intValue());
        job.setAttackRows(((Number) mlResponse.getOrDefault("attackRows", 0)).intValue());
        job.setNormalRows(((Number) mlResponse.getOrDefault("normalRows", 0)).intValue());
        job.setAvgConfidence(((Number) mlResponse.getOrDefault("avgConfidence", 0.0)).doubleValue());
        job.setCreatedAt(Instant.now());

        Object breakdownObj = mlResponse.get("categoryBreakdown");
        if (breakdownObj instanceof Map<?, ?> rawMap) {
            Map<String, Integer> breakdown = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
                breakdown.put(String.valueOf(entry.getKey()), ((Number) entry.getValue()).intValue());
            }
            job.setCategoryBreakdown(breakdown);
        }

        CsvAnalysisJob savedJob = csvJobRepository.save(job);

        // Persist predicted rows (up to 500 returned by FastAPI) into detection_alerts for reporting
        Object predsObj = mlResponse.get("predictions");
        if (predsObj instanceof List<?> predList) {
            List<DetectionAlert> alertsToSave = new ArrayList<>();
            Instant now = Instant.now();
            for (Object item : predList) {
                if (item instanceof Map<?, ?> row) {
                    DetectionAlert alert = new DetectionAlert();
                    alert.setTimestamp(now);
                    alert.setSrcIp(String.valueOf(row.get("srcIp")));
                    alert.setDstIp(String.valueOf(row.get("dstIp")));
                    alert.setSrcPort(((Number) row.get("srcPort")).intValue());
                    alert.setDstPort(((Number) row.get("dstPort")).intValue());
                    alert.setProtocol(((Number) row.get("protocol")).intValue());
                    alert.setAttackCategory(String.valueOf(row.get("attackCategory")));
                    alert.setAttack(Boolean.TRUE.equals(row.get("isAttack")));
                    alert.setConfidence(((Number) row.get("confidence")).doubleValue());
                    alert.setSource("CSV");
                    alertsToSave.add(alert);
                }
            }
            if (!alertsToSave.isEmpty()) {
                alertRepository.saveAll(alertsToSave);
            }
        }

        Map<String, Object> response = new LinkedHashMap<>(mlResponse);
        response.put("jobId", savedJob.getId());
        response.put("createdAt", savedJob.getCreatedAt());
        return response;
    }

    public List<CsvAnalysisJob> getRecentJobs() {
        return csvJobRepository.findTop20ByOrderByCreatedAtDesc();
    }
}

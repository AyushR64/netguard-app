package com.netguard.service;

import com.netguard.entity.DetectionAlert;
import com.netguard.entity.ForecastSnapshot;
import com.netguard.entity.ModelMetric;
import com.netguard.repository.BlockedIpRepository;
import com.netguard.repository.DetectionAlertRepository;
import com.netguard.repository.ForecastSnapshotRepository;
import com.netguard.repository.ModelMetricRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class DashboardAndReportService {

    private final DetectionAlertRepository alertRepository;
    private final ForecastSnapshotRepository forecastRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final ModelMetricRepository modelMetricRepository;
    private final MonitorOrchestrationService monitorService;
    private final MongoTemplate mongoTemplate;

    public DashboardAndReportService(
            DetectionAlertRepository alertRepository,
            ForecastSnapshotRepository forecastRepository,
            BlockedIpRepository blockedIpRepository,
            ModelMetricRepository modelMetricRepository,
            MonitorOrchestrationService monitorService,
            MongoTemplate mongoTemplate) {
        this.alertRepository = alertRepository;
        this.forecastRepository = forecastRepository;
        this.blockedIpRepository = blockedIpRepository;
        this.modelMetricRepository = modelMetricRepository;
        this.monitorService = monitorService;
        this.mongoTemplate = mongoTemplate;
    }

    public Map<String, Object> getDashboardSummary() {
        Instant last24h = Instant.now().minus(24, ChronoUnit.HOURS);

        long totalFlows = alertRepository.count();
        long totalThreats = alertRepository.countByAttackTrue();
        long threatsLast24h = alertRepository.countByAttackTrueAndTimestampAfter(last24h);
        long blockedCount = blockedIpRepository.countByStatus("BLOCKED");

        List<ModelMetric> metrics = modelMetricRepository.findAllByOrderByAccuracyDesc();
        double topAccuracy = metrics.stream()
                .filter(m -> "DETECTION".equalsIgnoreCase(m.getTaskType()))
                .mapToDouble(ModelMetric::getAccuracy)
                .max()
                .orElse(0.0);

        ForecastSnapshot latestForecast = forecastRepository.findTopByOrderByWindowEndTimeDesc().orElse(null);
        List<DetectionAlert> recentAlerts = alertRepository.findTop10ByOrderByTimestampDesc();

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("kpis", Map.of(
                "totalFlows", totalFlows,
                "totalThreats", totalThreats,
                "threatsLast24h", threatsLast24h,
                "blockedIps", blockedCount,
                "topModelAccuracy", topAccuracy
        ));
        summary.put("latestForecast", latestForecast);
        summary.put("traffic24h", buildHourlyTimeline(last24h));
        summary.put("attackDistribution", buildAttackDistribution());
        summary.put("modelMetrics", metrics);
        summary.put("recentAlerts", recentAlerts);
        summary.put("mlHealth", monitorService.getMlHealth());
        return summary;
    }

    private List<Map<String, Object>> buildHourlyTimeline(Instant since) {
        ZoneId zone = ZoneId.systemDefault();
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("HH:00");
        ZonedDateTime nowHour = ZonedDateTime.now(zone).truncatedTo(ChronoUnit.HOURS);

        Map<String, int[]> buckets = new LinkedHashMap<>();
        for (int i = 23; i >= 0; i--) {
            String label = nowHour.minusHours(i).format(fmt);
            buckets.put(label, new int[]{0, 0}); // [normal, attack]
        }

        Query query = new Query(Criteria.where("timestamp").gte(since));
        query.fields().include("timestamp").include("attack");
        List<DetectionAlert> recent = mongoTemplate.find(query, DetectionAlert.class);

        for (DetectionAlert alert : recent) {
            if (alert.getTimestamp() == null) continue;
            String label = alert.getTimestamp().atZone(zone).truncatedTo(ChronoUnit.HOURS).format(fmt);
            int[] counts = buckets.get(label);
            if (counts != null) {
                if (alert.isAttack()) {
                    counts[1]++;
                } else {
                    counts[0]++;
                }
            }
        }

        List<Map<String, Object>> timeline = new ArrayList<>();
        for (Map.Entry<String, int[]> entry : buckets.entrySet()) {
            Map<String, Object> point = new LinkedHashMap<>();
            point.put("hour", entry.getKey());
            point.put("normal", entry.getValue()[0]);
            point.put("attacks", entry.getValue()[1]);
            timeline.add(point);
        }
        return timeline;
    }

    private List<Map<String, Object>> buildAttackDistribution() {
        Query query = new Query(Criteria.where("attack").is(true));
        query.fields().include("attackCategory");
        List<DetectionAlert> attacks = mongoTemplate.find(query, DetectionAlert.class);

        Map<String, Long> counts = new LinkedHashMap<>();
        for (DetectionAlert alert : attacks) {
            String cat = alert.getAttackCategory() != null ? alert.getAttackCategory() : "Unknown";
            counts.put(cat, counts.getOrDefault(cat, 0L) + 1L);
        }

        List<Map<String, Object>> result = new ArrayList<>();
        counts.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
                .forEach(entry -> result.add(Map.of("category", entry.getKey(), "count", entry.getValue())));
        return result;
    }

    public Map<String, Object> searchAlerts(
            Instant startDate,
            Instant endDate,
            String category,
            String source,
            String srcIp,
            Boolean onlyAttacks,
            int page,
            int size) {

        List<Criteria> criteriaList = new ArrayList<>();
        if (startDate != null && endDate != null) {
            criteriaList.add(Criteria.where("timestamp").gte(startDate).lte(endDate));
        } else if (startDate != null) {
            criteriaList.add(Criteria.where("timestamp").gte(startDate));
        } else if (endDate != null) {
            criteriaList.add(Criteria.where("timestamp").lte(endDate));
        }

        if (category != null && !category.isBlank() && !"ALL".equalsIgnoreCase(category)) {
            criteriaList.add(Criteria.where("attackCategory").is(category));
        }
        if (source != null && !source.isBlank() && !"ALL".equalsIgnoreCase(source)) {
            criteriaList.add(Criteria.where("source").is(source.toUpperCase()));
        }
        if (srcIp != null && !srcIp.isBlank()) {
            criteriaList.add(Criteria.where("srcIp").regex(srcIp.trim(), "i"));
        }
        if (Boolean.TRUE.equals(onlyAttacks)) {
            criteriaList.add(Criteria.where("attack").is(true));
        }

        Criteria combined = criteriaList.isEmpty()
                ? null
                : new Criteria().andOperator(criteriaList.toArray(new Criteria[0]));

        Query countQuery = new Query();
        Query pageQuery = new Query();
        if (combined != null) {
            countQuery.addCriteria(combined);
            pageQuery.addCriteria(combined);
        }

        long total = mongoTemplate.count(countQuery, DetectionAlert.class);

        pageQuery.with(PageRequest.of(
                Math.max(page, 0),
                Math.min(Math.max(size, 1), 200),
                Sort.by(Sort.Direction.DESC, "timestamp")
        ));

        List<DetectionAlert> items = mongoTemplate.find(pageQuery, DetectionAlert.class);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("items", items);
        result.put("total", total);
        result.put("page", page);
        result.put("size", size);
        return result;
    }

    public List<ForecastSnapshot> getRecentForecasts() {
        List<ForecastSnapshot> list = new ArrayList<>(forecastRepository.findTop60ByOrderByWindowEndTimeDesc());
        Collections.reverse(list); // chronological order for charts
        return list;
    }
}

package com.netguard.service;

import com.netguard.entity.DetectionAlert;
import com.netguard.entity.ForecastSnapshot;
import com.netguard.repository.DetectionAlertRepository;
import com.netguard.repository.ForecastSnapshotRepository;
import org.springframework.messaging.simp.SimpMessagingTemplate;
import org.springframework.stereotype.Service;

import java.time.Instant;

@Service
public class EventIngestionService {

    private final DetectionAlertRepository alertRepository;
    private final ForecastSnapshotRepository forecastRepository;
    private final SimpMessagingTemplate messagingTemplate;

    public EventIngestionService(
            DetectionAlertRepository alertRepository,
            ForecastSnapshotRepository forecastRepository,
            SimpMessagingTemplate messagingTemplate) {
        this.alertRepository = alertRepository;
        this.forecastRepository = forecastRepository;
        this.messagingTemplate = messagingTemplate;
    }

    public DetectionAlert ingestAlert(DetectionAlert alert) {
        if (alert.getTimestamp() == null) {
            alert.setTimestamp(Instant.now());
        }
        if (alert.getSource() == null || alert.getSource().isBlank()) {
            alert.setSource("LIVE");
        }
        DetectionAlert saved = alertRepository.save(alert);
        messagingTemplate.convertAndSend("/topic/alerts", saved);
        return saved;
    }

    public ForecastSnapshot ingestForecast(ForecastSnapshot snapshot) {
        if (snapshot.getWindowEndTime() == null) {
            snapshot.setWindowEndTime(Instant.now());
        }
        ForecastSnapshot saved = forecastRepository.save(snapshot);
        messagingTemplate.convertAndSend("/topic/forecasts", saved);
        return saved;
    }
}
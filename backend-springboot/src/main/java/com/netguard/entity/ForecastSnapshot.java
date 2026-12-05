package com.netguard.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.IndexDirection;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@Document(collection = "forecast_snapshots")
public class ForecastSnapshot {

    @Id
    private String id;

    @Indexed(direction = IndexDirection.DESCENDING)
    private Instant windowEndTime = Instant.now();

    private int horizonSeconds;
    private double attackProbability;
    private String riskLevel; // "LOW", "MEDIUM", "HIGH", "CRITICAL"
    private String likelyCategory;
    private Map<String, Object> windowStats;
    private List<String> topDrivers;

    public ForecastSnapshot() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public Instant getWindowEndTime() { return windowEndTime; }
    public void setWindowEndTime(Instant windowEndTime) { this.windowEndTime = windowEndTime; }

    public int getHorizonSeconds() { return horizonSeconds; }
    public void setHorizonSeconds(int horizonSeconds) { this.horizonSeconds = horizonSeconds; }

    public double getAttackProbability() { return attackProbability; }
    public void setAttackProbability(double attackProbability) { this.attackProbability = attackProbability; }

    public String getRiskLevel() { return riskLevel; }
    public void setRiskLevel(String riskLevel) { this.riskLevel = riskLevel; }

    public String getLikelyCategory() { return likelyCategory; }
    public void setLikelyCategory(String likelyCategory) { this.likelyCategory = likelyCategory; }

    public Map<String, Object> getWindowStats() { return windowStats; }
    public void setWindowStats(Map<String, Object> windowStats) { this.windowStats = windowStats; }

    public List<String> getTopDrivers() { return topDrivers; }
    public void setTopDrivers(List<String> topDrivers) { this.topDrivers = topDrivers; }
}

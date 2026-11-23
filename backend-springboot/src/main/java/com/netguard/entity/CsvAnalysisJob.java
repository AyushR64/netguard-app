package com.netguard.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.IndexDirection;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.Map;

@Document(collection = "csv_analysis_jobs")
public class CsvAnalysisJob {

    @Id
    private String id;

    private String fileName;
    private String uploadedBy;
    private int totalRows;
    private int attackRows;
    private int normalRows;
    private double avgConfidence;
    private Map<String, Integer> categoryBreakdown;

    @Indexed(direction = IndexDirection.DESCENDING)
    private Instant createdAt = Instant.now();

    public CsvAnalysisJob() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getFileName() { return fileName; }
    public void setFileName(String fileName) { this.fileName = fileName; }

    public String getUploadedBy() { return uploadedBy; }
    public void setUploadedBy(String uploadedBy) { this.uploadedBy = uploadedBy; }

    public int getTotalRows() { return totalRows; }
    public void setTotalRows(int totalRows) { this.totalRows = totalRows; }

    public int getAttackRows() { return attackRows; }
    public void setAttackRows(int attackRows) { this.attackRows = attackRows; }

    public int getNormalRows() { return normalRows; }
    public void setNormalRows(int normalRows) { this.normalRows = normalRows; }

    public double getAvgConfidence() { return avgConfidence; }
    public void setAvgConfidence(double avgConfidence) { this.avgConfidence = avgConfidence; }

    public Map<String, Integer> getCategoryBreakdown() { return categoryBreakdown; }
    public void setCategoryBreakdown(Map<String, Integer> categoryBreakdown) { this.categoryBreakdown = categoryBreakdown; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
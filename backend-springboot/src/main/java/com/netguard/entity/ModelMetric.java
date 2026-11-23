package com.netguard.entity;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "model_metrics")
@JsonIgnoreProperties(ignoreUnknown = true)
public class ModelMetric {

    @Id
    private String id;

    private String modelName;

    @Indexed
    private String taskType; // "DETECTION" or "FORECASTING"

    private double accuracy;
    private double precision;
    private double recall;
    private double f1Score;
    private Double attackRecall;
    private Double rocAuc;
    private String trainedAt;

    public ModelMetric() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }

    public String getTaskType() { return taskType; }
    public void setTaskType(String taskType) { this.taskType = taskType; }

    public double getAccuracy() { return accuracy; }
    public void setAccuracy(double accuracy) { this.accuracy = accuracy; }

    public double getPrecision() { return precision; }
    public void setPrecision(double precision) { this.precision = precision; }

    public double getRecall() { return recall; }
    public void setRecall(double recall) { this.recall = recall; }

    public double getF1Score() { return f1Score; }
    public void setF1Score(double f1Score) { this.f1Score = f1Score; }

    public Double getAttackRecall() { return attackRecall; }
    public void setAttackRecall(Double attackRecall) { this.attackRecall = attackRecall; }

    public Double getRocAuc() { return rocAuc; }
    public void setRocAuc(Double rocAuc) { this.rocAuc = rocAuc; }

    public String getTrainedAt() { return trainedAt; }
    public void setTrainedAt(String trainedAt) { this.trainedAt = trainedAt; }
}
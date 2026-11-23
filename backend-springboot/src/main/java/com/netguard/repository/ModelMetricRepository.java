package com.netguard.repository;

import com.netguard.entity.ModelMetric;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface ModelMetricRepository extends MongoRepository<ModelMetric, String> {
    List<ModelMetric> findAllByOrderByAccuracyDesc();
    Optional<ModelMetric> findByModelName(String modelName);
}
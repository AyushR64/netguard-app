package com.netguard.repository;

import com.netguard.entity.ForecastSnapshot;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface ForecastSnapshotRepository extends MongoRepository<ForecastSnapshot, String> {
    Optional<ForecastSnapshot> findTopByOrderByWindowEndTimeDesc();
    List<ForecastSnapshot> findTop60ByOrderByWindowEndTimeDesc();
}
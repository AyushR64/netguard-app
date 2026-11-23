package com.netguard.repository;

import com.netguard.entity.DetectionAlert;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.time.Instant;
import java.util.List;

public interface DetectionAlertRepository extends MongoRepository<DetectionAlert, String> {
    List<DetectionAlert> findTop10ByOrderByTimestampDesc();
    long countByAttackTrue();
    long countByTimestampAfter(Instant since);
    long countByAttackTrueAndTimestampAfter(Instant since);
}